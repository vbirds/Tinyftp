#define _GNU_SOURCE
#include <crypt.h>
#include <sys/types.h>
#include <shadow.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <errno.h>
#include <stdarg.h>

#include "common.h"
#include "ftpproto.h"
#include "sckutil.h"
#include "commsocket.h"
#include "str.h"
#include "ftpcodes.h"
#include "tunable.h"
#include "privsock.h"
#include "log.h"

#define DATA_BUF_SIZE 65536

static void handle_alarm_timeout(int sig);
static void handle_data_alarm(int sig);
static void handle_sigurg(int sig);
static void start_cmdio_alarm(void);
static void start_data_alarm(void);

static void check_abor(session_t *sess);
static void log_session(session_t *sess, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

void ftp_relply(session_t *sess, int status, const char *text);
static void ftp_lrelply(session_t *sess, int status, const char *text);
static void ftp_frelply(session_t *sess, const char *text); /*feature relply*/

static void upload_common(session_t *sess, int is_append);
static void limit_rate(session_t *sess, long bytes, int is_upload);

static int get_transfer_fd(session_t *sess);
static int get_port_fd(session_t *sess);
static int get_pasv_fd(session_t *sess);

static int cmd_allowed_before_login(const char *cmd);

static void  do_user(session_t *sess);
static void  do_pass(session_t *sess);
static void  do_cwd(session_t *sess);
static void  do_cdup(session_t *sess);
static void  do_quit(session_t *sess);
static void  do_port(session_t *sess);
static void  do_pasv(session_t *sess);
static void  do_eprt(session_t *sess);
static void  do_epsv(session_t *sess);
static void  do_type(session_t *sess);
static void  do_stru(session_t *sess);
static void  do_mode(session_t *sess);
static void  do_retr(session_t *sess);
static void  do_stor(session_t *sess);
static void  do_appe(session_t *sess);
static void  do_list(session_t *sess);
static void  do_nlst(session_t *sess);
static void  do_rest(session_t *sess);
static void  do_abor(session_t *sess);
static void  do_pwd(session_t *sess);
static void  do_mkd(session_t *sess);
static void  do_rmd(session_t *sess);
static void  do_dele(session_t *sess);
static void  do_rnfr(session_t *sess);
static void  do_rnto(session_t *sess);
static void  do_site(session_t *sess);
static void  do_syst(session_t *sess);
static void  do_feat(session_t *sess);
static void  do_size(session_t *sess);
static void  do_mdtm(session_t *sess);
static void  do_opts(session_t *sess);
static void  do_stat(session_t *sess);
static void  do_noop(session_t *sess);
static void  do_help(session_t *sess);
static void  do_allo(session_t *sess);

typedef struct ftpcmd
{
	const char *cmd;
	void (*cmd_handler)(session_t *sess);
} ftpcmd_t;

/*命令映射*/
static ftpcmd_t ctrl_cmds[] = {
	/*访问控制命令*/
	{"USER",  do_user },
	{"PASS",  do_pass },
	{"CWD",   do_cwd  },
	{"XCWD",  do_cwd  },
	{"CDUP",  do_cdup },
	{"XCUP",  do_cdup },
	{"QUIT",  do_quit },
	{"ACCT",  NULL    },
	{"SMNT",  NULL    },
	{"REIN",  NULL    },
	/*传输参数命令*/
	{"PORT",  do_port },
	{"PASV",  do_pasv },
	{"EPRT",  do_eprt },
	{"EPSV",  do_epsv },
	{"TYPE",  do_type },
	{"STRU",  do_stru },
	{"MODE",  do_mode },
	/*服务命令*/
	{"RETR",  do_retr },
	{"STOR",  do_stor },
	{"APPE",  do_appe },
	{"LIST",  do_list },
	{"NLST",  do_nlst },
	{"REST",  do_rest },
	{"ABOR",  do_abor },
	{"\377\364\377\362ABOR", do_abor },
	{"PWD",   do_pwd  },
	{"XPWD",  do_pwd  },
	{"MKD",   do_mkd  },
	{"XMKD",  do_mkd  },
	{"RMD",   do_rmd  },
	{"XRMD",  do_rmd  },
	{"DELE",  do_dele },
	{"RNFR",  do_rnfr },
	{"RNTO",  do_rnto },
	{"SITE",  do_site },
	{"SYST",  do_syst },
	{"FEAT",  do_feat },
	{"SIZE",  do_size },
	{"MDTM",  do_mdtm },
	{"OPTS",  do_opts },
	{"STAT",  do_stat },
	{"NOOP",  do_noop },
	{"HELP",  do_help },
	{"STOU",  NULL    },
	{"ALLO",  do_allo }
};

session_t *p_sess;

/* 信号处理函数里只使用异步信号安全的 write/_exit */
static void write_str_safe(int fd, const char *s)
{
	size_t len = strlen(s);
	while (len > 0)
	{
		ssize_t n = write(fd, s, len);
		if (n <= 0)
		{
			return;
		}
		s += n;
		len -= (size_t)n;
	}
}

/* 控制连接空闲超时 */
static void handle_alarm_timeout(int sig)
{
	(void)sig;
	write_str_safe(p_sess->ctrl_fd, "421 Timeout.\r\n");
	_exit(EXIT_FAILURE);
}

/* 数据连接超时：一个周期内没有任何数据传输才算超时 */
static void handle_data_alarm(int sig)
{
	(void)sig;
	if (p_sess->data_process == 0)
	{
		write_str_safe(p_sess->ctrl_fd, "421 Data timeout. Reconnect. Sorry.\r\n");
		_exit(EXIT_FAILURE);
	}
	//否则，当前处于数据传输的状态收到了超时信号
	p_sess->data_process = 0;
	alarm(tunable_data_connection_timeout);
}

static void handle_sigurg(int sig)
{
	(void)sig;
	if (p_sess->data_fd == -1)
	{
		return;
	}

	//处于数据传输状态
	char cmdline[MAX_COMMAND_LINE] = {0};
	int ret = readline(p_sess->ctrl_fd, cmdline, MAX_COMMAND_LINE);
	if (ret <= 0)
	{
		_exit(EXIT_FAILURE);
	}
	str_trim_crlf(cmdline);
	/*判断是否ABOR命令*/
	if (strcmp(cmdline, "ABOR") == 0
		|| strcmp(cmdline,"\377\364\377\362ABOR") == 0)
	{
		p_sess->abor_received = 1;
		//断开数据连接通道
		shutdown(p_sess->data_fd, SHUT_RDWR);
	}
	else //错误命令
	{
		//500
		write_str_safe(p_sess->ctrl_fd, "500 Unknown command.\r\n");
	}
}

/*检查ABOR是否接收*/
static void check_abor(session_t *sess)
{
	if (sess->abor_received == 1)
	{
		sess->abor_received = 0;
		ftp_relply(sess, FTP_BADSENDNET, "Transfer aborted.");
		ftp_relply(sess, FTP_ABOROK, "ABOR successful.");
	}
}

static void install_handler(int sig, void (*handler)(int), int flags)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = flags;
	sigaction(sig, &sa, NULL);
}

static void start_cmdio_alarm(void)
{
	if (tunable_idle_session_timeout > 0)
	{
		install_handler(SIGALRM, handle_alarm_timeout, 0);
		alarm(tunable_idle_session_timeout);
	}
}

static void start_data_alarm(void)
{
	p_sess->data_process = 0;
	if (tunable_data_connection_timeout > 0)
	{
		install_handler(SIGALRM, handle_data_alarm, 0);
		alarm(tunable_data_connection_timeout);
	}
	else
	{
		//关闭先前安装的控制连接闹钟
		alarm(0);
	}
}

void handle_child(session_t *sess)
{
	int ret = 0;
	ftp_relply(sess, FTP_GREET, "(tinyftpd 1.0)");

	while (1)
	{
		memset(sess->cmdline, 0, sizeof(sess->cmdline));
		memset(sess->cmd, 0, sizeof(sess->cmd));
		memset(sess->arg, 0, sizeof(sess->arg));

		/*启动闹钟*/
		start_cmdio_alarm();

		ret = readline(sess->ctrl_fd, (void*)(sess->cmdline), MAX_COMMAND_LINE);
		if (ret < 0)
		{
			ERR_EXIT("readline");
		}
		else if (ret == 0)
		{
			log_session(sess, "disconnected");
			exit(EXIT_SUCCESS);
		}

		//去除\r\n
		str_trim_crlf(sess->cmdline);
		//解析FTP命令和参数
		str_split(sess->cmdline, sess->cmd, sizeof(sess->cmd),
			sess->arg, sizeof(sess->arg), ' ');
		//将命令转换为大写
		str_upper(sess->cmd);
		//处理FTP命令
		int i = 0;
		int size = sizeof(ctrl_cmds) / sizeof(ctrl_cmds[0]);
		for (i = 0; i < size; ++i)
		{
			if (strcmp(ctrl_cmds[i].cmd, sess->cmd) == 0)
			{
				if (!sess->logged_in && !cmd_allowed_before_login(sess->cmd))
				{
					/* 未认证：除少数命令外一律拒绝（此时进程仍是 root，绝不能执行文件操作） */
					ftp_relply(sess, FTP_LOGINERR, "Please login with USER and PASS.");
				}
				else if (ctrl_cmds[i].cmd_handler != NULL)
				{
					ctrl_cmds[i].cmd_handler(sess);
				}
				else
				{
					/*未实现命令*/
					ftp_relply(sess, FTP_COMMANDNOTIMPL, "Command not implemented.");
				}
				break;
			}
		} /*end for*/
		if (i == size)
		{
			/*不认识命令*/
			ftp_relply(sess, FTP_BADCMD, "Unknown command.");
		}
	}
}

/* 发送 "NNN<sep>text\r\n"：sep 为 ' ' 表示最后一行，'-' 表示多行应答的非末行 */
static void ftp_send_line(session_t *sess, int status, char sep, const char *text)
{
	char buf[MAX_ARG + 64];
	int len = snprintf(buf, sizeof(buf), "%d%c%s\r\n", status, sep, text);
	if (len >= (int)sizeof(buf))
	{
		len = sizeof(buf) - 1;
	}
	if (len > 0)
	{
		writen(sess->ctrl_fd, buf, len);
	}
}

void ftp_relply(session_t *sess, int status, const char *text)
{
	ftp_send_line(sess, status, ' ', text);
}

static void ftp_lrelply(session_t *sess, int status, const char *text)
{
	ftp_send_line(sess, status, '-', text);
}

static void ftp_frelply(session_t *sess, const char *text)
{
	char buf[MAX_ARG + 64];
	int len = snprintf(buf, sizeof(buf), " %s\r\n", text);
	if (len >= (int)sizeof(buf))
	{
		len = sizeof(buf) - 1;
	}
	if (len > 0)
	{
		writen(sess->ctrl_fd, buf, len);
	}
}

/* 未登录时允许执行的命令 */
static int cmd_allowed_before_login(const char *cmd)
{
	static const char *allowed[] = { "USER", "PASS", "QUIT", "FEAT", "SYST", "NOOP", "HELP", "OPTS", NULL };
	for (int i = 0; allowed[i] != NULL; ++i)
	{
		if (strcmp(allowed[i], cmd) == 0)
		{
			return 1;
		}
	}
	return 0;
}

/* 带"客户端地址 用户名"前缀的日志 */
static void log_session(session_t *sess, const char *fmt, ...)
{
	char ip[INET_ADDRSTRLEN] = {0};
	char msg[1536];
	va_list ap;

	inet_ntop(AF_INET, &sess->peer_addr, ip, sizeof(ip));
	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	log_msg("%s %s: %s", ip, sess->username[0] ? sess->username : "-", msg);
}

/* 取单调时钟（秒 + 微秒） */
static void get_now(long *sec, long *usec)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	*sec = (long)ts.tv_sec;
	*usec = ts.tv_nsec / 1000;
}

/*
 * 限速：这一块 bytes 字节按限定速率"应该"花 bytes/max 秒，
 * 实际只花了 elapsed 秒，则睡眠差值。max 为 0 表示不限速。
 */
static void limit_rate(session_t *sess, long bytes, int is_upload)
{
	sess->data_process = 1;

	unsigned int max = is_upload ? sess->bw_upload_rate_max : sess->bw_download_rate_max;
	if (max > 0)
	{
		long sec, usec;
		get_now(&sec, &usec);
		double elapsed = (double)(sec - sess->bw_transfer_start_sec)
			+ (double)(usec - sess->bw_transfer_start_usec) / 1000000.0;
		double expected = (double)bytes / (double)max;
		if (expected > elapsed)
		{
			nano_sleep(expected - elapsed);
		}
	}
	/*重新更新时间*/
	get_now(&sess->bw_transfer_start_sec, &sess->bw_transfer_start_usec);
}


/* ---------------------------------------------------------------------- */
/* 登录认证                                                               */
/* ---------------------------------------------------------------------- */

/* 用户名是否在拒绝登录列表（deny_file，每行一个用户名，# 开头为注释）里 */
static int user_in_deny_file(const char *name)
{
	if (tunable_deny_file == NULL)
	{
		return 0;
	}
	FILE *fp = fopen(tunable_deny_file, "r");
	if (fp == NULL)
	{
		return 0;
	}
	char line[256];
	int found = 0;
	while (!found && fgets(line, sizeof(line), fp) != NULL)
	{
		str_trim_crlf(line);
		char *p = line;
		while (*p == ' ' || *p == '\t')
		{
			p++;
		}
		if (*p == '#' || *p == '\0')
		{
			continue;
		}
		found = (strcmp(p, name) == 0);
	}
	fclose(fp);
	return found;
}

static int shell_is_valid(const char *shell)
{
	int ok = 0;
	char *s;
	setusershell();
	while ((s = getusershell()) != NULL)
	{
		if (strcmp(s, shell) == 0)
		{
			ok = 1;
			break;
		}
	}
	endusershell();
	return ok;
}

/* 是否允许该用户通过 FTP 登录（root 永远不允许） */
static int user_login_allowed(const struct passwd *pw)
{
	if (pw->pw_uid == 0)
	{
		return 0;
	}
	if (tunable_check_shell && !shell_is_valid(pw->pw_shell))
	{
		return 0;
	}
	return !user_in_deny_file(pw->pw_name);
}

/* 登录失败：延迟一下以拖慢暴力破解，次数用尽则断开连接 */
static void login_failed(session_t *sess)
{
	sess->has_user = 0;
	sess->uid = (uid_t)-1;
	log_session(sess, "login failed (%u)", sess->login_failures + 1);
	sleep(1);
	sess->login_failures++;
	if (tunable_max_login_attempts > 0 && sess->login_failures >= tunable_max_login_attempts)
	{
		ftp_relply(sess, FTP_LOGINERR, "Too many failed login attempts.");
		exit(EXIT_FAILURE);
	}
	ftp_relply(sess, FTP_LOGINERR, "Login incorrect");
}

static void  do_user(session_t *sess)
{
	//USER XXX
	if (sess->logged_in)
	{
		ftp_relply(sess, FTP_LOGINERR, "Can't change to another user.");
		return;
	}
	/* 不论用户是否存在都回 331，避免被用来枚举用户名；不存在的用户在 PASS 时失败 */
	struct passwd *pw = getpwnam(sess->arg);
	size_t ulen = strnlen(sess->arg, sizeof(sess->username) - 1);	/* 仅用于日志，过长则截断 */
	memcpy(sess->username, sess->arg, ulen);
	sess->username[ulen] = '\0';
	sess->uid = (pw != NULL) ? pw->pw_uid : (uid_t)-1;
	sess->has_user = 1;
	ftp_relply(sess, FTP_GIVEPWORD, "Please specify the password");
}

/* 彻底降权为登录用户：先附加组、再 gid、最后 uid（real/effective/saved 全部切换） */
static void drop_privileges(const struct passwd *pw)
{
	if (tunable_chroot_local_user)
	{
		if (chdir(pw->pw_dir) < 0 || chroot(".") < 0)
		{
			ERR_EXIT("chroot");
		}
	}
	if (initgroups(pw->pw_name, pw->pw_gid) < 0)
	{
		ERR_EXIT("initgroups");
	}
	if (setgid(pw->pw_gid) < 0)
	{
		ERR_EXIT("setgid");
	}
	if (setuid(pw->pw_uid) < 0)
	{
		ERR_EXIT("setuid");
	}
	/* 确认无法再恢复 root */
	if (setuid(0) == 0)
	{
		fprintf(stderr, "tinyftpd: privilege drop failed\n");
		exit(EXIT_FAILURE);
	}
	if (chdir(tunable_chroot_local_user ? "/" : pw->pw_dir) < 0)
	{
		ERR_EXIT("chdir");
	}
}

static void  do_pass(session_t *sess)
{
	//PASS 123456
	if (sess->logged_in)
	{
		ftp_relply(sess, FTP_LOGINERR, "Already logged in.");
		return;
	}
	if (!sess->has_user)
	{
		ftp_relply(sess, FTP_NEEDUSER, "Login with USER first.");
		return;
	}
	/* 一次 USER 只允许一次 PASS 尝试 */
	sess->has_user = 0;

	struct passwd *pw = (sess->uid == (uid_t)-1) ? NULL : getpwuid(sess->uid);
	if (pw == NULL || !user_login_allowed(pw))
	{
		login_failed(sess);
		return;
	}

	struct spwd *sp = getspnam(pw->pw_name);
	if (sp == NULL || sp->sp_pwdp == NULL || sp->sp_pwdp[0] == '\0'
		|| sp->sp_pwdp[0] == '!' || sp->sp_pwdp[0] == '*')
	{
		/* 没有密码记录、空密码或被锁定的账号，一律不允许 */
		login_failed(sess);
		return;
	}

	// 加密明文并验证密码
	char *encrypted_pass = crypt(sess->arg, sp->sp_pwdp);
	if (encrypted_pass == NULL || strcmp(encrypted_pass, sp->sp_pwdp) != 0)
	{
		login_failed(sess);
		return;
	}

	/* 先降权，再回复 230：降权失败时客户端不会误以为已登录 */
	drop_privileges(pw);
	sess->logged_in = 1;
	sess->uid = getuid();

	/*更改掩码*/
	umask(tunable_local_umask);

	//接收SIGURG
	signal(SIGURG, handle_sigurg);
	/*开启接收SIGURG*/
	activate_sigurg(sess->ctrl_fd);

	// 登入成功
	log_session(sess, "login ok");
	ftp_relply(sess, FTP_LOGINOK, "Login successful");
}

/* ---------------------------------------------------------------------- */
/* 数据连接                                                               */
/* ---------------------------------------------------------------------- */

static int get_port_fd(session_t *sess)
{
	priv_sock_send_cmd(sess->child_fd, PRIV_SOCK_GET_DATA_SOCK);
	unsigned short port = ntohs(sess->port_addr->sin_port);
	char ip[INET_ADDRSTRLEN] = {0};
	inet_ntop(AF_INET, &sess->port_addr->sin_addr, ip, sizeof(ip));
	/*发送端口*/
	priv_sock_send_int(sess->child_fd, (int)port);
	/*发送ip*/
	priv_sock_send_buf(sess->child_fd, ip, strlen(ip));
	/*接受应答*/
	char res = priv_sock_get_result(sess->child_fd);
	if (res != PRIV_SOCK_RESULT_OK)
	{
		return 0;
	}
	/*接收文件描述符*/
	sess->data_fd = priv_sock_recv_fd(sess->child_fd);
	return sess->data_fd >= 0;
}

static int get_pasv_fd(session_t *sess)
{
	priv_sock_send_cmd(sess->child_fd, PRIV_SOCK_PASV_ACCETP);
	char res = priv_sock_get_result(sess->child_fd);
	if (res != PRIV_SOCK_RESULT_OK)
	{
		return 0;
	}
	sess->data_fd = priv_sock_recv_fd(sess->child_fd);
	return sess->data_fd >= 0;
}

/* 建立数据连接。失败时已向客户端回复 425，调用者直接返回即可 */
static int get_transfer_fd(session_t *sess)
{
	if (sess->port_addr == NULL && !sess->pasv_pending)
	{
		ftp_relply(sess, FTP_BADSENDCONN, "Use PORT or PASV first.");
		return 0;
	}

	int ok;
	if (sess->pasv_pending)
	{
		ok = get_pasv_fd(sess);
		sess->pasv_pending = 0;
	}
	else
	{
		ok = get_port_fd(sess);
	}
	/* PORT / PASV 都只对一次传输有效 */
	free(sess->port_addr);
	sess->port_addr = NULL;

	if (!ok)
	{
		ftp_relply(sess, FTP_BADSENDCONN, "Failed to establish connection.");
		return 0;
	}

	/*开启数据连接闹钟*/
	start_data_alarm();
	return 1;
}

/* 关闭数据连接并恢复控制连接的空闲计时 */
static void finish_transfer(session_t *sess)
{
	if (sess->data_fd != -1)
	{
		close(sess->data_fd);
		sess->data_fd = -1;
	}
	start_cmdio_alarm();
}

/* ---------------------------------------------------------------------- */
/* 目录列表                                                               */
/* ---------------------------------------------------------------------- */

/* 把一个目录项格式化成 ls -l 风格的一行（以 \r\n 结尾）。name 用于显示，path 用于 readlink */
static void format_list_line(char *buf, size_t size, const char *name,
	const char *path, const struct stat *sbuf)
{
	char link_target[PATH_MAX + 1] = {0};
	const char *perms = statbuf_get_perms((struct stat *)sbuf);
	const char *datebuf = statbuf_get_date((struct stat *)sbuf);

	if (S_ISLNK(sbuf->st_mode))
	{
		ssize_t n = readlink(path, link_target, sizeof(link_target) - 1);
		if (n < 0)
		{
			n = 0;
		}
		link_target[n] = '\0';
		snprintf(buf, size, "%s %3d %-8d %-8d %-8lu %s %s -> %s\r\n", perms,
			(int)sbuf->st_nlink, (int)sbuf->st_uid, (int)sbuf->st_gid,
			(unsigned long)sbuf->st_size, datebuf, name, link_target);
	}
	else
	{
		snprintf(buf, size, "%s %3d %-8d %-8d %-8lu %s %s\r\n", perms,
			(int)sbuf->st_nlink, (int)sbuf->st_uid, (int)sbuf->st_gid,
			(unsigned long)sbuf->st_size, datebuf, name);
	}
}

/* 解析 LIST/NLST 的参数：形如 "[-la] [path]" */
static void parse_list_args(const char *arg, int *show_hidden, const char **path)
{
	const char *p = arg;
	*show_hidden = 0;
	*path = NULL;
	while (*p == '-')
	{
		for (p++; *p && *p != ' '; p++)
		{
			if (*p == 'a' || *p == 'A')
			{
				*show_hidden = 1;
			}
		}
		while (*p == ' ')
		{
			p++;
		}
	}
	if (*p != '\0')
	{
		*path = p;
	}
}

static void send_list_entry(session_t *sess, int detail, const char *name, const char *path)
{
	char buf[PATH_MAX * 2 + 256];
	struct stat sbuf;
	if (lstat(path, &sbuf) < 0)
	{
		return;
	}
	if (detail)
	{
		format_list_line(buf, sizeof(buf), name, path, &sbuf);
	}
	else
	{
		snprintf(buf, sizeof(buf), "%s\r\n", name);
	}
	if (writen(sess->data_fd, buf, strlen(buf)) < 0)
	{
		return;
	}
	sess->data_process = 1;
}

static void list_common(session_t *sess, int detail)
{
	int show_hidden;
	const char *path;
	parse_list_args(sess->arg, &show_hidden, &path);
	const char *target = path ? path : ".";

	struct stat st;
	if (stat(target, &st) < 0)
	{
		ftp_relply(sess, FTP_FILEFAIL, "Failed to list directory.");
		return;
	}
	// 创建数据连接
	if (get_transfer_fd(sess) == 0)
	{
		return;
	}
	//向客户端响应 150
	ftp_relply(sess, FTP_DATACONN, "Here comes the directory listing.");

	if (S_ISDIR(st.st_mode))
	{
		struct dirent **names = NULL;
		int n = scandir(target, &names, NULL, alphasort);
		for (int i = 0; i < n; ++i)
		{
			const char *name = names[i]->d_name;
			if (!sess->abor_received && (show_hidden || name[0] != '.'))
			{
				char full[PATH_MAX * 2];
				snprintf(full, sizeof(full), "%s/%s", target, name);
				send_list_entry(sess, detail, name, full);
			}
			free(names[i]);
		}
		free(names);
	}
	else
	{
		send_list_entry(sess, detail, target, target);
	}

	finish_transfer(sess);
	if (sess->abor_received)
	{
		check_abor(sess);
	}
	else
	{
		ftp_relply(sess, FTP_TRANSFEROK, "Directory send OK.");
	}
}

/* ---------------------------------------------------------------------- */
/* 上传 / 下载                                                            */
/* ---------------------------------------------------------------------- */

/*上传文件。is_append 为 1 表示 APPE，否则为 STOR（可配合 REST 断点续传）*/
static void upload_common(session_t *sess, int is_append)
{
	/*保存断点*/
	long long offset = sess->restart_pos;
	sess->restart_pos = 0;

	/* 不带 O_APPEND（否则 REST 的 lseek 无效），也不带 O_TRUNC（数据连接建立前不破坏原文件）。
	 * O_NONBLOCK 避免打开 FIFO 时被阻塞 */
	int fd = open(sess->arg, O_CREAT | O_WRONLY | O_NONBLOCK, 0666);
	if (fd == -1)
	{
		ftp_relply(sess, FTP_UPLOADFAIL, "Could not create file.");
		return;
	}
	struct stat sbuf;
	if (fstat(fd, &sbuf) < 0 || !S_ISREG(sbuf.st_mode))
	{
		close(fd);
		ftp_relply(sess, FTP_FILEFAIL, "Could not create file.");
		return;
	}
	//加锁（非阻塞）
	if (lock_file_write(fd) == -1)
	{
		close(fd);
		ftp_relply(sess, FTP_FILEFAIL, "File is busy.");
		return;
	}

	// 创建数据连接
	if (get_transfer_fd(sess) == 0)
	{
		close(fd);
		return;
	}

	//STOR / REST + STOR / APPE
	int seek_ok;
	if (is_append)
	{
		seek_ok = lseek(fd, 0, SEEK_END) >= 0;
	}
	else if (offset > 0)
	{
		seek_ok = lseek(fd, (off_t)offset, SEEK_SET) >= 0;
	}
	else
	{
		seek_ok = ftruncate(fd, 0) == 0 && lseek(fd, 0, SEEK_SET) >= 0;
	}
	if (!seek_ok)
	{
		close(fd);
		finish_transfer(sess);
		ftp_relply(sess, FTP_FILEFAIL, "Could not create file.");
		return;
	}

	ftp_relply(sess, FTP_DATACONN, "Ok to send data.");

	char *buf = malloc(DATA_BUF_SIZE);
	long long total = 0;
	int flag = 0;	/* 0 成功, 1 网络读失败, 2 本地写失败 */
	if (buf == NULL)
	{
		flag = 2;
	}
	/*记录当前时间*/
	get_now(&sess->bw_transfer_start_sec, &sess->bw_transfer_start_usec);
	while (buf != NULL)
	{
		ssize_t ret = read(sess->data_fd, buf, DATA_BUF_SIZE);
		if (ret == -1)
		{
			if (errno == EINTR)
			{
				continue;
			}
			flag = 1;
			break;
		}
		else if (ret == 0)  //传输完成
		{
			break;
		}

		if (sess->abor_received == 1)
		{
			flag = 1;
			break;
		}
		if (writen(fd, buf, ret) != ret)
		{
			flag = 2;
			break;
		}
		total += ret;
		//限速
		limit_rate(sess, ret, 1);
	}
	free(buf);

	close(fd);
	finish_transfer(sess);
	log_session(sess, "%s %s %lld bytes %s", is_append ? "APPE" : "STOR", sess->arg, total,
		sess->abor_received ? "aborted" : (flag == 0 ? "ok" : "failed"));

	if (sess->abor_received)
	{
		check_abor(sess);
	}
	else if (flag == 0)
	{
		ftp_relply(sess, FTP_TRANSFEROK, "Transfer complete.");
	}
	else if (flag == 1)
	{
		ftp_relply(sess, FTP_BADSENDNET, "Failure reading from network stream.");
	}
	else
	{
		ftp_relply(sess, FTP_BADSENDFILE, "Failure writing to local file.");
	}
}

/*下载文件 支持断点续载*/
static void  do_retr(session_t *sess)
{
	long long offset = sess->restart_pos;
	sess->restart_pos = 0;

	//先打开并检查文件，再建立数据连接（文件不存在时不必浪费数据连接）
	int fd = open(sess->arg, O_RDONLY | O_NONBLOCK);
	if (fd == -1)
	{
		ftp_relply(sess, FTP_FILEFAIL, "Failed to open file.");
		return;
	}
	//判断是否为普通文件
	struct stat sbuf;
	if (fstat(fd, &sbuf) < 0 || !S_ISREG(sbuf.st_mode))
	{
		close(fd);
		ftp_relply(sess, FTP_FILEFAIL, "Failed to open file.");
		return;
	}
	//加锁（非阻塞）
	if (lock_file_read(fd) == -1)
	{
		close(fd);
		ftp_relply(sess, FTP_FILEFAIL, "File is busy.");
		return;
	}

	// 创建数据连接
	if (get_transfer_fd(sess) == 0)
	{
		close(fd);
		return;
	}

	long long bytes_to_send = sbuf.st_size;
	if (offset > bytes_to_send)
	{
		bytes_to_send = 0;
	}
	else
	{
		bytes_to_send -= offset;
	}

	//向客户端响应 150
	char text[MAX_ARG + 128];
	snprintf(text, sizeof(text), "Opening %s mode data connection for %s (%lld bytes).",
		sess->is_ascii ? "ASCII" : "BINARY", sess->arg, (long long)sbuf.st_size);
	ftp_relply(sess, FTP_DATACONN, text);

	/*为了方便，默认在此不对 ASCII 传输进行换行转换*/

	//零拷贝传输数据  下载文件
	int flag = 0;	/* 0 成功, 1 本地文件读失败, 2 网络写失败 */
	off_t pos = (off_t)offset;
	size_t chunk = DATA_BUF_SIZE;
	if (sess->bw_download_rate_max > 0 && sess->bw_download_rate_max < chunk)
	{
		chunk = sess->bw_download_rate_max;	/* 限速时用小块，保证节奏平滑 */
	}
	get_now(&sess->bw_transfer_start_sec, &sess->bw_transfer_start_usec);
	while (bytes_to_send > 0)
	{
		size_t num_this_time = bytes_to_send > (long long)chunk ? chunk : (size_t)bytes_to_send;
		ssize_t bytes = sendfile(sess->data_fd, fd, &pos, num_this_time);
		if (bytes == -1)
		{
			if (errno == EINTR)
			{
				continue;
			}
			flag = 2;
			break;
		}
		if (bytes == 0)
		{
			flag = 1;	/* 文件在传输过程中被截断 */
			break;
		}
		bytes_to_send -= bytes;
		/*限速*/
		limit_rate(sess, bytes, 0);
		if (sess->abor_received == 1)
		{
			break;
		}
	}/*end while*/

	close(fd);
	finish_transfer(sess);
	log_session(sess, "RETR %s %lld bytes %s", sess->arg,
		(long long)(sbuf.st_size - offset > 0 ? sbuf.st_size - offset : 0) - bytes_to_send,
		sess->abor_received ? "aborted" : (flag == 0 ? "ok" : "failed"));

	if (sess->abor_received)
	{
		check_abor(sess);
	}
	else if (flag == 0)
	{
		ftp_relply(sess, FTP_TRANSFEROK, "Transfer complete.");
	}
	else if (flag == 1)
	{
		ftp_relply(sess, FTP_BADSENDFILE, "Failure reading from local file.");
	}
	else
	{
		ftp_relply(sess, FTP_BADSENDNET, "Failure writing to network stream.");
	}
}

/*上传文件 STOR 支持断点续传*/
static void  do_stor(session_t *sess)
{
	upload_common(sess, 0);
}

static void  do_appe(session_t *sess)
{
	upload_common(sess, 1);
}

static void  do_list(session_t *sess)
{
	list_common(sess, 1);
}

static void  do_nlst(session_t *sess)
{
	list_common(sess, 0);
}

/* ---------------------------------------------------------------------- */
/* 其它命令                                                               */
/* ---------------------------------------------------------------------- */

static void  do_cwd(session_t *sess)
{
	if (chdir(sess->arg) < 0)
	{
		ftp_relply(sess, FTP_NOPERM, "Failed to change directory.");
		return;
	}

	ftp_relply(sess, FTP_CWDOK, "Directory successfully changed.");
}

static void  do_cdup(session_t *sess)
{
	if (chdir("..") < 0)
	{
		ftp_relply(sess, FTP_NOPERM, "Failed to change directory.");
		return;
	}

	ftp_relply(sess, FTP_CWDOK, "Directory successfully changed.");
}

static void  do_quit(session_t *sess)
{
	//221应答
	log_session(sess, "quit");
	ftp_relply(sess, FTP_GOODBYE, "Goodbye.");
	exit(EXIT_SUCCESS);
}

/* 校验并保存主动模式的目标地址。通过返回 1，否则已回复错误并返回 0 */
static int set_port_addr(session_t *sess, const struct sockaddr_in *addr)
{
	/* 防御 FTP bounce：数据连接只能回连控制连接的对端地址，且不能是特权端口 */
	if (addr->sin_addr.s_addr != sess->peer_addr.s_addr || ntohs(addr->sin_port) < 1024)
	{
		ftp_relply(sess, FTP_BADCMD, "Illegal PORT command (address or port not allowed).");
		return 0;
	}
	if (sess->port_addr == NULL)
	{
		sess->port_addr = (struct sockaddr_in *)malloc(sizeof(struct sockaddr_in));
		if (sess->port_addr == NULL)
		{
			ftp_relply(sess, FTP_FILEFAIL, "Out of memory.");
			return 0;
		}
	}
	*sess->port_addr = *addr;

	/* PORT 取代先前的 PASV：让特权进程关掉等待中的监听套接字 */
	if (sess->pasv_pending)
	{
		priv_sock_send_cmd(sess->child_fd, PRIV_SOCK_PASV_CLOSE);
		sess->pasv_pending = 0;
	}
	return 1;
}

static void  do_port(session_t *sess)
{
	//PORT 192,168,150,13,123,233  //最后两个 一个是高八位 一个是低八位
	if (!tunable_port_enable)
	{
		ftp_relply(sess, FTP_COMMANDNOTIMPL, "PORT command is disabled.");
		return;
	}

	unsigned int v[6];
	char extra;
	int n = sscanf(sess->arg, "%u,%u,%u,%u,%u,%u%c",
		&v[2], &v[3], &v[4], &v[5], &v[0], &v[1], &extra);
	if (n != 6)
	{
		ftp_relply(sess, FTP_BADOPTS, "Illegal PORT command.");
		return;
	}
	for (int i = 0; i < 6; ++i)
	{
		if (v[i] > 255)
		{
			ftp_relply(sess, FTP_BADOPTS, "Illegal PORT command.");
			return;
		}
	}

	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	unsigned char *p = (unsigned char *)&addr.sin_port;
	p[0] = v[0];
	p[1] = v[1];
	p = (unsigned char *)&addr.sin_addr;
	p[0] = v[2];
	p[1] = v[3];
	p[2] = v[4];
	p[3] = v[5];

	if (set_port_addr(sess, &addr))
	{
		ftp_relply(sess, FTP_PORTOK, "PORT command successful. Consider using PASV.");
	}
}

/* EPRT |1|132.235.1.2|6275| ：仅支持 IPv4 */
static void  do_eprt(session_t *sess)
{
	if (!tunable_port_enable)
	{
		ftp_relply(sess, FTP_COMMANDNOTIMPL, "EPRT command is disabled.");
		return;
	}

	char delim = sess->arg[0];
	if (delim == '\0' || delim < 33 || delim > 126)
	{
		ftp_relply(sess, FTP_BADOPTS, "Illegal EPRT command.");
		return;
	}
	/* 按分隔符手工切成 proto / ip / port 三段 */
	char copy[MAX_ARG];
	snprintf(copy, sizeof(copy), "%s", sess->arg + 1);
	char *fields[3] = { NULL, NULL, NULL };
	char *cur = copy;
	for (int i = 0; i < 3; ++i)
	{
		char *end = strchr(cur, delim);
		if (end == NULL)
		{
			ftp_relply(sess, FTP_BADOPTS, "Illegal EPRT command.");
			return;
		}
		*end = '\0';
		fields[i] = cur;
		cur = end + 1;
	}
	if (strcmp(fields[0], "1") != 0)
	{
		ftp_relply(sess, FTP_EPSUBAD, "Network protocol not supported, use (1).");
		return;
	}
	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	long long port = str_tolonglong(fields[2]);
	if (inet_pton(AF_INET, fields[1], &addr.sin_addr) != 1 || port < 1 || port > 65535)
	{
		ftp_relply(sess, FTP_BADOPTS, "Illegal EPRT command.");
		return;
	}
	addr.sin_port = htons((unsigned short)port);

	if (set_port_addr(sess, &addr))
	{
		ftp_relply(sess, FTP_EPRTOK, "EPRT command successful. Consider using EPSV.");
	}
}

/* 请求特权进程创建被动监听套接字，成功返回端口，失败返回 0 */
static unsigned short open_pasv_listener(session_t *sess)
{
	/* PASV 取代先前的 PORT */
	free(sess->port_addr);
	sess->port_addr = NULL;

	priv_sock_send_cmd(sess->child_fd, PRIV_SOCK_PASV_LISTEN);
	unsigned short port = (unsigned short)priv_sock_get_int(sess->child_fd);
	sess->pasv_pending = (port != 0);
	return port;
}

static void  do_pasv(session_t *sess)
{
	if (!tunable_pasv_enable)
	{
		ftp_relply(sess, FTP_COMMANDNOTIMPL, "PASV command is disabled.");
		return;
	}

	unsigned short port = open_pasv_listener(sess);
	if (port == 0)
	{
		ftp_relply(sess, FTP_FILEFAIL, "Cannot open passive connection.");
		return;
	}

	/* 应答中的 IP 取控制连接的本端地址，无需依赖 listen_address 配置 */
	const unsigned char *a = (const unsigned char *)&sess->local_addr;
	char text[128];
	snprintf(text, sizeof(text), "Entering Passive Mode (%u,%u,%u,%u,%u,%u).",
		a[0], a[1], a[2], a[3], port >> 8, port & 0xFF);

	ftp_relply(sess, FTP_PASVOK, text);
}

static void  do_epsv(session_t *sess)
{
	if (!tunable_pasv_enable)
	{
		ftp_relply(sess, FTP_COMMANDNOTIMPL, "EPSV command is disabled.");
		return;
	}
	/* EPSV 的参数：协议号 1(IPv4)，或 ALL；不带参数也可 */
	if (sess->arg[0] != '\0' && strcmp(sess->arg, "1") != 0 && strcasecmp(sess->arg, "ALL") != 0)
	{
		ftp_relply(sess, FTP_EPSUBAD, "Network protocol not supported, use (1).");
		return;
	}
	unsigned short port = open_pasv_listener(sess);
	if (port == 0)
	{
		ftp_relply(sess, FTP_FILEFAIL, "Cannot open passive connection.");
		return;
	}
	char text[128];
	snprintf(text, sizeof(text), "Entering Extended Passive Mode (|||%u|).", port);
	ftp_relply(sess, FTP_EPSVOK, text);
}

static void  do_type(session_t *sess)
{
	if (strcasecmp(sess->arg, "A") == 0 || strcasecmp(sess->arg, "A N") == 0)
	{
		sess->is_ascii = 1;
		ftp_relply(sess, FTP_TYPEOK, "Switching to ASCII mode.");
	}
	else if (strcasecmp(sess->arg, "I") == 0 || strcasecmp(sess->arg, "L 8") == 0)
	{
		sess->is_ascii = 0;
		ftp_relply(sess, FTP_TYPEOK, "Switching to Binary mode.");
	}
	else
	{
		ftp_relply(sess, FTP_BADCMD, "Unrecognised TYPE command.");
	}
}

static void  do_stru(session_t *sess)
{
	if (strcasecmp(sess->arg, "F") == 0)
	{
		ftp_relply(sess, FTP_STRUOK, "Structure set to F.");
	}
	else
	{
		ftp_relply(sess, FTP_BADSTRU, "Bad STRU command.");
	}
}

static void  do_mode(session_t *sess)
{
	if (strcasecmp(sess->arg, "S") == 0)
	{
		ftp_relply(sess, FTP_MODEOK, "Mode set to S.");
	}
	else
	{
		ftp_relply(sess, FTP_BADMODE, "Bad MODE command.");
	}
}

static void  do_rest(session_t *sess)
{
	long long pos = str_tolonglong(sess->arg);
	if (pos < 0)
	{
		ftp_relply(sess, FTP_BADOPTS, "Invalid REST parameter.");
		return;
	}
	sess->restart_pos = pos;
	char text[128];
	snprintf(text, sizeof(text), "Restart position accepted (%lld).", sess->restart_pos);
	ftp_relply(sess, FTP_RESTOK, text);//350
}

static void  do_abor(session_t *sess)
{
	//225
	ftp_relply(sess, FTP_ABOR_NOCONN, "No transfer to ABOR.");
}

static void  do_pwd(session_t *sess)
{
	char dir[PATH_MAX] = {0};
	char text[PATH_MAX * 2 + 16];

	if (getcwd(dir, sizeof(dir)) == NULL)
	{
		ftp_relply(sess, FTP_FILEFAIL, "Cannot get current directory.");
		return;
	}
	/* RFC 959：路径中的双引号需要写成两个双引号 */
	size_t off = 0;
	text[off++] = '"';
	for (const char *p = dir; *p && off < sizeof(text) - 3; ++p)
	{
		if (*p == '"')
		{
			text[off++] = '"';
		}
		text[off++] = *p;
	}
	text[off++] = '"';
	text[off] = '\0';

	ftp_relply(sess, FTP_PWDOK, text);
}

/*新建文件夹*/
static void  do_mkd(session_t *sess)
{
	//0777 & umask
	if (mkdir(sess->arg, 0777) < 0)
	{
		ftp_relply(sess, FTP_FILEFAIL, "Create directory operation failed.");//550
		return;
	}
	log_session(sess, "MKD %s", sess->arg);
	char text[PATH_MAX + MAX_ARG + 32];
	/*判断是否绝对路径*/
	if (sess->arg[0] == '/')
	{
		snprintf(text, sizeof(text), "\"%s\" created", sess->arg);
	}
	else
	{
		char dir[PATH_MAX] = {0};
		if (getcwd(dir, sizeof(dir)) == NULL)
		{
			dir[0] = '\0';
		}
		size_t len = strlen(dir);
		snprintf(text, sizeof(text), "\"%s%s%s\" created", dir,
			(len > 0 && dir[len - 1] == '/') ? "" : "/", sess->arg);
	}
	ftp_relply(sess, FTP_MKDIROK, text);
}

/*删除空目录*/
static void  do_rmd(session_t *sess)
{
	if (rmdir(sess->arg) < 0)
	{
		ftp_relply(sess, FTP_FILEFAIL, "Remove directory operation failed."); //550
		return;
	}
	log_session(sess, "RMD %s", sess->arg);
	ftp_relply(sess, FTP_RMDIROK, "Remove directory operation successful.");//250
}

/*删除文件*/
static void  do_dele(session_t *sess)
{
	if (unlink(sess->arg) < 0)
	{
		ftp_relply(sess, FTP_FILEFAIL, "Delete operation failed."); //550
		return;
	}
	log_session(sess, "DELE %s", sess->arg);
	ftp_relply(sess, FTP_DELEOK, "Delete operation successful."); //250
}

static void  do_rnfr(session_t *sess)
{
	struct stat sbuf;
	free(sess->rnfr_name);
	sess->rnfr_name = NULL;

	if (lstat(sess->arg, &sbuf) < 0)
	{
		ftp_relply(sess, FTP_FILEFAIL, "RNFR command failed.");
		return;
	}
	sess->rnfr_name = strdup(sess->arg);
	if (sess->rnfr_name == NULL)
	{
		ftp_relply(sess, FTP_FILEFAIL, "Out of memory.");
		return;
	}
	ftp_relply(sess, FTP_RNFROK, "Ready for RNTO.");
}

static void  do_rnto(session_t *sess)
{
	if (sess->rnfr_name == NULL)
	{
		ftp_relply(sess, FTP_NEEDRNFR, "RNFR required first.");
		return;
	}

	int ret = rename(sess->rnfr_name, sess->arg);
	if (ret == 0)
	{
		log_session(sess, "RENAME %s -> %s", sess->rnfr_name, sess->arg);
	}
	/* 不论成功与否，一次 RNFR 只对应一次 RNTO */
	free(sess->rnfr_name);
	sess->rnfr_name = NULL;
	if (ret < 0)
	{
		ftp_relply(sess, FTP_FILEFAIL, "Rename failed.");
		return;
	}
	ftp_relply(sess, FTP_RENAMEOK, "Rename successful.");
}

static void  do_site(session_t *sess)
{
	ftp_relply(sess, FTP_COMMANDNOTIMPL, "SITE command not implemented.");
}

static void  do_allo(session_t *sess)
{
	ftp_relply(sess, FTP_ALLOOK, "ALLO command ignored.");
}

static void  do_syst(session_t *sess)
{
	ftp_relply(sess, FTP_SYSTOK, "UNIX Type: L8");
}

static void  do_feat(session_t *sess)
{
	ftp_lrelply(sess, FTP_FEAT, "Features:");

	if (tunable_port_enable)
	{
		ftp_frelply(sess, "EPRT");
	}
	if (tunable_pasv_enable)
	{
		ftp_frelply(sess, "EPSV");
		ftp_frelply(sess, "PASV");
	}
	ftp_frelply(sess, "MDTM");
	ftp_frelply(sess, "REST STREAM");
	ftp_frelply(sess, "SIZE");
	ftp_frelply(sess, "UTF8");

	ftp_relply(sess, FTP_FEAT, "End");
}

/*获取文件大小*/
static void  do_size(session_t *sess)
{
	struct stat buf;
	memset(&buf, 0, sizeof(buf));

	/*如果不是普通文件则返回错误*/
	if (stat(sess->arg, &buf) < 0 || !S_ISREG(buf.st_mode))
	{
		ftp_relply(sess, FTP_FILEFAIL, "Could not get file size.");
		return;
	}

	char text[64];
	snprintf(text, sizeof(text), "%lld", (long long)buf.st_size);
	ftp_relply(sess, FTP_SIZEOK, text);
}

/* 文件最后修改时间（UTC），格式 YYYYMMDDHHMMSS */
static void  do_mdtm(session_t *sess)
{
	struct stat buf;
	struct tm tm;
	if (stat(sess->arg, &buf) < 0 || !S_ISREG(buf.st_mode) || gmtime_r(&buf.st_mtime, &tm) == NULL)
	{
		ftp_relply(sess, FTP_FILEFAIL, "Could not get file modification time.");
		return;
	}
	char text[32];
	strftime(text, sizeof(text), "%Y%m%d%H%M%S", &tm);
	ftp_relply(sess, FTP_MDTMOK, text);
}

/* 服务器总是按 UTF-8（8 位透明）传输文件名 */
static void  do_opts(session_t *sess)
{
	if (strcasecmp(sess->arg, "UTF8 ON") == 0 || strcasecmp(sess->arg, "UTF8 OFF") == 0)
	{
		ftp_relply(sess, FTP_OPTSOK, "Always in UTF8 mode.");
	}
	else
	{
		ftp_relply(sess, FTP_BADOPTS, "Option not understood.");
	}
}

static void  do_stat(session_t *sess)
{
	if (sess->arg[0] != '\0')
	{
		struct stat sbuf;
		if (lstat(sess->arg, &sbuf) < 0)
		{
			ftp_relply(sess, FTP_FILEFAIL, "No such file or directory.");
			return;
		}
		ftp_lrelply(sess, FTP_STATFILE_OK, "Status follows:");
		char buf[PATH_MAX * 2 + 256];
		format_list_line(buf, sizeof(buf), sess->arg, sess->arg, &sbuf);
		writen(sess->ctrl_fd, buf, strlen(buf));
		ftp_relply(sess, FTP_STATFILE_OK, "End of status");
		return;
	}

	char text[1024] = {0};

	ftp_lrelply(sess, FTP_STATOK, "FTP server status:");

	//连接ip
	char peer[INET_ADDRSTRLEN] = {0};
	inet_ntop(AF_INET, &sess->peer_addr, peer, sizeof(peer));
	snprintf(text, sizeof(text), "Connected to %s", peer);
	ftp_frelply(sess, text);

	//登入用户（chroot 之后 /etc/passwd 不可见，getpwuid 可能返回 NULL）
	struct passwd *pw = getpwuid(sess->uid);
	snprintf(text, sizeof(text), "Logged in as %s", pw ? pw->pw_name : "(unknown)");
	ftp_frelply(sess, text);

	//ascii ?
	ftp_frelply(sess, sess->is_ascii ? "TYPE: ASCII" : "TYPE: BINARY");

	//上传下载速率
	if (sess->bw_download_rate_max > 0)
	{
		snprintf(text, sizeof(text), "Session download limit in byte/s is %u", sess->bw_download_rate_max);
		ftp_frelply(sess, text);
	}
	if (sess->bw_upload_rate_max > 0)
	{
		snprintf(text, sizeof(text), "Session upload limit in byte/s is %u", sess->bw_upload_rate_max);
		ftp_frelply(sess, text);
	}
	// session_timeout
	if (tunable_idle_session_timeout > 0)
	{
		snprintf(text, sizeof(text), "Session timeout in seconds is %u", tunable_idle_session_timeout);
		ftp_frelply(sess, text);
	}

	ftp_frelply(sess, "Control connection is plain text");
	ftp_frelply(sess, "Data connections will be plain text");

	snprintf(text, sizeof(text), "At session startup, client count was %u", sess->num_clients);
	ftp_frelply(sess, text);

	ftp_frelply(sess, "Tinyftpd 1.0");

	ftp_relply(sess, FTP_STATOK, "End of status");
}

static void  do_noop(session_t *sess)
{
	//FTP_NOOPOK 200
	ftp_relply(sess, FTP_NOOPOK, "NOOP ok.");
}

static void  do_help(session_t *sess)
{
	ftp_lrelply(sess, FTP_HELP, "The following commands are recognized.");

	ftp_frelply(sess, "ABOR ALLO APPE CDUP CWD  DELE EPRT EPSV FEAT HELP LIST MDTM MKD");
	ftp_frelply(sess, "MODE NLST NOOP OPTS PASS PASV PORT PWD  QUIT REST RETR RMD  RNFR");
	ftp_frelply(sess, "RNTO SIZE STAT STOR STRU SYST TYPE USER XCUP XCWD XMKD XPWD XRMD");

	ftp_relply(sess, FTP_HELP, "Help OK.");
}
