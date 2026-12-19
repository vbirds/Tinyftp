#ifndef  _TUNABLE_H_
#define  _TUNABLE_H_

extern int 				tunable_pasv_enable;
extern int 				tunable_port_enable;
extern int 				tunable_chroot_local_user;  /* 登录后 chroot 到用户家目录 */
extern int 				tunable_check_shell;        /* 要求用户 shell 列在 /etc/shells */
extern unsigned int 	tunable_listen_port;
extern unsigned int 	tunable_max_clients;
extern unsigned int 	tunable_max_per_ip;
extern unsigned int 	tunable_accept_timeout;
extern unsigned int 	tunable_connect_timeout;
extern unsigned int 	tunable_idle_session_timeout;
extern unsigned int 	tunable_data_connection_timeout;
extern unsigned int 	tunable_local_umask;
extern unsigned int 	tunable_upload_max_rate;
extern unsigned int 	tunable_download_max_rate;
extern int 				tunable_syslog_enable;      /* 同时写 syslog */
extern unsigned int 	tunable_pasv_min_port;      /* 被动模式端口范围，0 表示由系统分配 */
extern unsigned int 	tunable_pasv_max_port;
extern unsigned int 	tunable_max_login_attempts; /* 单连接允许的登录失败次数 */
extern const char 		*tunable_listen_address;
extern const char 		*tunable_deny_file;         /* 禁止登录的用户名列表文件 */


#endif /*_TUNABLE_H_*/