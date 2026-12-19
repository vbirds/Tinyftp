#include "commsocket.h"
#include "sckutil.h"
#include "session.h"
#include "parseconf.h"
#include "tunable.h"
#include "ftpproto.h"
#include "ftpcodes.h"
#include "common.h"
#include "hash.h"
#include <getopt.h>

#define DEFAULT_CONF_PATH   "/etc/tinyftpd.conf"
#define LEGACY_CONF_PATH    "../tinyftpd.conf"

static void paint_conf(void)
{
	printf("tunable_pasv_enable: %d\n", 			tunable_pasv_enable);
	printf("tunable_port_enable: %d\n", 			tunable_port_enable);
	printf("tunable_chroot_local_user: %d\n", 		tunable_chroot_local_user);
	printf("tunable_check_shell: %d\n", 			tunable_check_shell);
	printf("tunable_listen_port: %u\n", 			tunable_listen_port);
	printf("tunable_max_clients: %u\n",			tunable_max_clients);
	printf("tunable_max_per_ip:  %u\n", 			tunable_max_per_ip);
	printf("tunable_accept_timeout: %u\n", 		tunable_accept_timeout);
	printf("tunable_connect_timeout: %u\n", 		tunable_connect_timeout);
	printf("tunable_idle_session_timeout: %u\n", 	tunable_idle_session_timeout);
	printf("tunable_data_connection_timeout: %u\n",tunable_data_connection_timeout);
	printf("tunable_local_umask: %o\n", 			tunable_local_umask);
	printf("tunable_upload_max_rate: %u\n", 		tunable_upload_max_rate);
	printf("tunable_download_max_rate: %u\n", 		tunable_download_max_rate);
	printf("tunable_max_login_attempts: %u\n", 	tunable_max_login_attempts);
	printf("tunable_deny_file: %s\n", 				tunable_deny_file);
	printf("tunable_listen_address: %s\n", 		tunable_listen_address ? tunable_listen_address : "NULL");
	fflush(stdout);
}

extern session_t *p_sess;
static unsigned int s_children;

static hash_t *s_ip_count_hash;
static hash_t *s_pid_ip_hash;  //pid与ip对应关系哈希表

static void check_limits(session_t *sess);
static void handle_sigchld(int sig);
static unsigned int hash_func(unsigned int buckets, void *key);

static unsigned int handle_ip_count(void *ip);
static void drop_ip_count(void *ip);

static void usage(const char *prog)
{
	fprintf(stderr, "usage: %s [-c config-file]\n", prog);
	exit(EXIT_FAILURE);
}

int main(int argc, char *argv[])
{
	const char *conf_path = NULL;
	int opt;

	while ((opt = getopt(argc, argv, "c:h")) != -1)
	{
		switch (opt)
		{
		case 'c':
			conf_path = optarg;
			break;
		default:
			usage(argv[0]);
		}
	}
	if (conf_path == NULL)
	{
		conf_path = (access(DEFAULT_CONF_PATH, R_OK) == 0) ? DEFAULT_CONF_PATH : LEGACY_CONF_PATH;
	}

	if (getuid() != 0)
	{
		fprintf(stderr, "tinyftpd: must be started as root\n");
		exit(EXIT_FAILURE);
	}

	parseconf_load_file(conf_path);
	paint_conf();

	session_t sess;
	memset(&sess, 0, sizeof(sess));
	sess.ctrl_fd = -1;
	sess.pasv_listen_fd = -1;
	sess.data_fd = -1;
	sess.parent_fd = -1;
	sess.child_fd = -1;
	p_sess = &sess;

	sess.bw_upload_rate_max = tunable_upload_max_rate;
	sess.bw_download_rate_max = tunable_download_max_rate;
	s_ip_count_hash = hash_alloc(256, hash_func);
	s_pid_ip_hash = hash_alloc(256, hash_func);
	if (s_ip_count_hash == NULL || s_pid_ip_hash == NULL)
	{
		fprintf(stderr, "tinyftpd: out of memory\n");
		exit(EXIT_FAILURE);
	}

	/* 客户端提前断开时 write 返回 EPIPE，而不是让进程被 SIGPIPE 杀死 */
	signal(SIGPIPE, SIG_IGN);
	signal(SIGCHLD, handle_sigchld);

	int listenfd = -1;
	int ret = sckServer_init(tunable_listen_address, tunable_listen_port, &listenfd);
	if (ret != Sck_Ok)
	{
		fprintf(stderr, "tinyftpd: cannot listen on port %u: %s\n",
			tunable_listen_port, strerror(ret > 0 ? ret : errno));
		exit(EXIT_FAILURE);
	}

	while (1)
	{
		int connfd = -1;
		struct sockaddr_in addr;
		memset(&addr, 0, sizeof(addr));

		ret = sckServer_accept(listenfd, &connfd, (void*)&addr, 0);
		if (ret != Sck_Ok)
		{
			/* EINTR（被 SIGCHLD 打断）等瞬时错误：继续接收；
			 * 句柄耗尽时稍等一下，避免空转 */
			if (ret == EMFILE || ret == ENFILE || ret == ENOMEM)
			{
				sleep(1);
			}
			continue;
		}

		/* 哈希表会被 SIGCHLD 处理函数访问，修改期间必须屏蔽该信号。
		 * 同时保证 fork 之后、登记 pid 之前子进程退出的通知不会丢失。 */
		sigset_t block, old;
		sigemptyset(&block);
		sigaddset(&block, SIGCHLD);
		sigprocmask(SIG_BLOCK, &block, &old);

		unsigned int ip = addr.sin_addr.s_addr;
		sess.num_this_ip = handle_ip_count(&ip);
		++s_children;
		sess.num_clients = s_children;

		pid_t pid = fork();
		if (pid == -1)
		{
			perror("fork");
			--s_children;
			drop_ip_count(&ip);
			sigprocmask(SIG_SETMASK, &old, NULL);
			close(connfd);
			continue;
		}
		if (pid == 0)
		{
			close(listenfd);
			sess.ctrl_fd = connfd;
			sess.peer_addr = addr.sin_addr;
			struct sockaddr_in local;
			socklen_t local_len = sizeof(local);
			if (getsockname(connfd, (struct sockaddr *)&local, &local_len) == 0)
			{
				sess.local_addr = local.sin_addr;
			}

			//让session中的进程忽略handle_sigchld处理函数
			signal(SIGCHLD, SIG_IGN);
			sigprocmask(SIG_SETMASK, &old, NULL);

			check_limits(&sess);
			//开启一个新会话
			begin_session(&sess);
			_exit(EXIT_SUCCESS);
		}

		hash_add_entry(s_pid_ip_hash, &pid, sizeof(pid), &ip, sizeof(unsigned int));
		close(connfd);
		sigprocmask(SIG_SETMASK, &old, NULL);
	}

	return 0;
}

static void check_limits(session_t *sess)
{
	if (tunable_max_clients > 0 && sess->num_clients > tunable_max_clients)
	{
		//421响应 FTP_TOO_MANY_USERS
		ftp_relply(sess, FTP_TOO_MANY_USERS, "There are too many connected users please try later");
		exit(EXIT_FAILURE);
	}

	if (tunable_max_per_ip >0 && sess->num_this_ip > tunable_max_per_ip)
	{
		//421响应 FTP_IP_LIMIT
		ftp_relply(sess, FTP_IP_LIMIT, "There are too many connecter from your internal addr");
		exit(EXIT_FAILURE);
	}
}

static void handle_sigchld(int sig)
{
	(void)sig;
	int saved_errno = errno;
	//避免僵尸进程
	pid_t pid;
	while ((pid = waitpid(-1, NULL, WNOHANG)) > 0)
	{
		--s_children;
		unsigned int *ip = hash_lookup_entry(s_pid_ip_hash, &pid, sizeof(pid));
		if (ip == NULL)
		{
			continue;
		}

		drop_ip_count(ip);
		hash_free_entry(s_pid_ip_hash, &pid, sizeof(pid));
	}
	errno = saved_errno;
}

static unsigned int hash_func(unsigned int buckets, void *key)
{
	unsigned int *number = (unsigned int*)key;

	return (*number) % buckets;
}

static unsigned int handle_ip_count(void *ip)
{
	unsigned int count;
	unsigned int *p_count = (unsigned int *)hash_lookup_entry(s_ip_count_hash,
		ip, sizeof(unsigned int));

	if (p_count == NULL)
	{
		//该ip第一次连接
		count = 1;
		hash_add_entry(s_ip_count_hash, ip, sizeof(unsigned int),
			&count, sizeof(unsigned int));
	}
	else
	{
		count = *p_count;
		++count;
		*p_count = count;
	}

	return count;
}

static void drop_ip_count(void *ip)
{
	unsigned int count;
	unsigned int *p_count = (unsigned int *)hash_lookup_entry(s_ip_count_hash,
		ip, sizeof(unsigned int));

	if (p_count == NULL)
	{
		return;
	}

	count = *p_count;
	if (count == 0)
	{
		return;
	}
	--count;
	*p_count = count;

	if (count == 0)
	{
		//删除表项
		hash_free_entry(s_ip_count_hash, ip, sizeof(unsigned int));
	}
}
