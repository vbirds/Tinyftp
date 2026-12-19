#include "privparent.h"
#include "sckutil.h"
#include "commsocket.h"
#include "common.h"
#include "privsock.h"
#include "tunable.h"
#include <grp.h>
#include <errno.h>
#include <sys/prctl.h>

static void privop_pasv_get_data_sock(session_t *sess);
static void privop_pasv_close(session_t *sess);
static void privop_pasv_listen(session_t *sess);
static void privop_pasv_accept(session_t *sess);

/*
 * 把当前进程降权为 nobody，只保留 CAP_NET_BIND_SERVICE（用于绑定 20 端口）。
 * 使用 PR_SET_KEEPCAPS + setuid，使 real/effective/saved uid 全部变成 nobody，
 * 进程无法再恢复 root。
 */
static void minimize_privilege(void)
{
	struct passwd *pw = getpwnam("nobody");
	if (pw == NULL)
	{
		fprintf(stderr, "tinyftpd: user 'nobody' does not exist\n");
		exit(EXIT_FAILURE);
	}

	if (prctl(PR_SET_KEEPCAPS, 1L, 0L, 0L, 0L) < 0)
	{
		ERR_EXIT("prctl(PR_SET_KEEPCAPS)");
	}
	if (setgroups(0, NULL) < 0 && errno != EPERM)
	{
		ERR_EXIT("setgroups");
	}
	if (setgid(pw->pw_gid) < 0)
	{
		ERR_EXIT("setgid");
	}
	if (setuid(pw->pw_uid) < 0)
	{
		ERR_EXIT("setuid");
	}

	/* setuid 后 effective 能力被清空，permitted 保留；重新只启用 NET_BIND_SERVICE */
	struct __user_cap_header_struct cap_header;
	struct __user_cap_data_struct cap_data[2];
	memset(&cap_header, 0, sizeof(cap_header));
	memset(cap_data, 0, sizeof(cap_data));
	cap_header.version = _LINUX_CAPABILITY_VERSION_3;
	cap_header.pid = 0;
	cap_data[0].effective = cap_data[0].permitted = (1u << CAP_NET_BIND_SERVICE);
	cap_data[0].inheritable = 0;
	if (syscall(__NR_capset, &cap_header, cap_data) < 0)
	{
		ERR_EXIT("capset");
	}
	if (setuid(0) == 0)
	{
		fprintf(stderr, "tinyftpd: privilege drop failed\n");
		exit(EXIT_FAILURE);
	}
}

void handle_parent(session_t *sess)
{
	/*将父进程变成nobody进程*/
	minimize_privilege();

	char cmd;
	while (1)
	{
		cmd = priv_sock_get_cmd(sess->parent_fd);
		//解析命令 处理命令
		switch (cmd)
		{
		case PRIV_SOCK_GET_DATA_SOCK:
			privop_pasv_get_data_sock(sess);
			break;
		case PRIV_SOCK_PASV_CLOSE:
			privop_pasv_close(sess);
			break;
		case PRIV_SOCK_PASV_LISTEN:
			privop_pasv_listen(sess);
			break;
		case PRIV_SOCK_PASV_ACCETP:
			privop_pasv_accept(sess);
			break;
		default:
			fprintf(stderr, "tinyftpd: unknown private command %d\n", cmd);
			exit(EXIT_FAILURE);
		}
	}
}

static void privop_pasv_get_data_sock(session_t *sess)
{
	/*接收port*/
	unsigned short port = (unsigned short)priv_sock_get_int(sess->parent_fd);
	/*接收ip*/
	char ip[INET_ADDRSTRLEN + 1] = {0};
	priv_sock_recv_buf(sess->parent_fd, ip, sizeof(ip) - 1);
	
	/*创建数据连接*/
	int data_sockfd = -1;
	
	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	//addr.sin_addr = inet_addr(ip)
	/* 纵深防御：即使协议进程被攻破，也只能回连控制连接的对端，且不能是特权端口 */
	if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1
		|| addr.sin_addr.s_addr != sess->peer_addr.s_addr
		|| port < 1024)
	{
		priv_sock_send_result(sess->parent_fd, PRIV_SOCK_RESULT_BAD);
		return;
	}
	
	
	/*绑定20端口*/
	//sckServer_init(tunable_listen_address, 20, &data_sockfd);
	char local_ip[INET_ADDRSTRLEN] = {0};
	inet_ntop(AF_INET, &sess->local_addr, local_ip, sizeof(local_ip));
	data_sockfd = tcp_client(local_ip, 20);
	
	if (data_sockfd == -1)
	{ 
		priv_sock_send_result(sess->parent_fd, PRIV_SOCK_RESULT_BAD);
		return;
	}
	
	if (connect_timeout(data_sockfd, &addr, tunable_connect_timeout) < 0)
	{
		close(data_sockfd);
		priv_sock_send_result(sess->parent_fd, PRIV_SOCK_RESULT_BAD);
		return;
	}
	/*发送成功信息*/
	priv_sock_send_result(sess->parent_fd, PRIV_SOCK_RESULT_OK);
	/*传输文件描述符*/
	priv_sock_send_fd(sess->parent_fd, data_sockfd);

	close(data_sockfd);
}
static void privop_pasv_close(session_t *sess)
{
	if (sess->pasv_listen_fd != -1)
	{
		close(sess->pasv_listen_fd);
		sess->pasv_listen_fd = -1;
	}
}
static void privop_pasv_listen(session_t *sess)
{
	/*监听套接字*/
	/* 在控制连接所在的本地地址上监听，端口由系统分配 */
	char ip[INET_ADDRSTRLEN] = {0};
	inet_ntop(AF_INET, &sess->local_addr, ip, sizeof(ip));

	int fd = -1;
	if (sess->pasv_listen_fd != -1)
	{
		close(sess->pasv_listen_fd);
		sess->pasv_listen_fd = -1;
	}
	if (sckServer_init(ip, 0, &fd) != Sck_Ok)
	{
		priv_sock_send_int(sess->parent_fd, 0);
		return;
	}
	sess->pasv_listen_fd = fd;
	
	struct sockaddr_in addr;
	socklen_t addrlen = sizeof(addr);
	if (getsockname(fd, (struct sockaddr *)&addr, &addrlen) < 0)
	{
		ERR_EXIT("getsockname");
	}
	unsigned short port = ntohs(addr.sin_port);
	priv_sock_send_int(sess->parent_fd, port);
}
static void privop_pasv_accept(session_t *sess)
{
	int connfd = -1;
	int ret = Sck_ErrParam;
	if (sess->pasv_listen_fd != -1)
	{
		ret = sckServer_accept(sess->pasv_listen_fd, &connfd, NULL, tunable_accept_timeout);
		//关闭监听套接字（一个监听套接字只服务一次传输）
		privop_pasv_close(sess);
	}
	if (ret != Sck_Ok)
	{
		priv_sock_send_result(sess->parent_fd, PRIV_SOCK_RESULT_BAD);
		return;
	}

	priv_sock_send_result(sess->parent_fd, PRIV_SOCK_RESULT_OK);
	priv_sock_send_fd(sess->parent_fd, connfd);

	close(connfd);
}
