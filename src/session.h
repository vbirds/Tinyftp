#ifndef _SESSION_H_
#define _SESSION_H_

#include "sckutil.h"

typedef struct session
{
	//控制连接
	uid_t uid;
	int  ctrl_fd;
	struct in_addr peer_addr;     /* 控制连接对端地址（用于校验 PORT） */
	struct in_addr local_addr;    /* 控制连接本端地址（用于 PASV 应答） */
	char cmdline[MAX_COMMAND_LINE];
	char cmd[MAX_COMMAND];
	char arg[MAX_ARG];
	
	//数据连接
	struct sockaddr_in *port_addr;
	int pasv_listen_fd;
	int data_fd;
	int data_process;  /*当前有没处于传输数据的状态*/
	int pasv_pending;  /*已发出 PASV/EPSV，监听套接字在特权进程里等待连接*/
	
	//限速
	unsigned int bw_upload_rate_max;
	unsigned int bw_download_rate_max;
	long bw_transfer_start_sec;
	long bw_transfer_start_usec;
	
	//父子进程通道
	int parent_fd;
	int child_fd;
	
	//FTP协议状态
	int is_ascii;
	long long restart_pos; //设置断点续传
	char *rnfr_name;
	int abor_received;
	
	//登录状态
	char username[64];            /* 登录用的用户名（仅用于日志） */
	int has_user;                 /* 已收到 USER */
	int logged_in;                /* 已通过 PASS 认证 */
	unsigned int login_failures;  /* 连续登录失败次数 */

	//连接数限制
	unsigned int num_clients;
	unsigned int num_this_ip;
	
} session_t;

void begin_session(session_t *sess);

#endif /*_SESSION_H_*/