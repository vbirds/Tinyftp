#include "log.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

static int s_use_syslog;

void log_open(int use_syslog)
{
	s_use_syslog = use_syslog;
	if (use_syslog)
	{
		openlog("tinyftpd", LOG_PID, LOG_DAEMON);
	}
}

void log_msg(const char *fmt, ...)
{
	char msg[2048];
	char line[2048 + 64];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);

	for (char *p = msg; *p; ++p)
	{
		unsigned char c = (unsigned char)*p;
		if (c < 0x20 || c == 0x7f)
		{
			*p = '?';
		}
	}

	if (s_use_syslog)
	{
		syslog(LOG_INFO, "%s", msg);
	}

	time_t now = time(NULL);
	struct tm tm;
	char ts[32] = "-";
	if (localtime_r(&now, &tm) != NULL)
	{
		strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm);
	}
	/* 一次 write，多个进程同时写同一个 stderr 时行不会交错 */
	int len = snprintf(line, sizeof(line), "%s [%d] %s\n", ts, (int)getpid(), msg);
	if (len > 0)
	{
		ssize_t r = write(STDERR_FILENO, line, (size_t)len);
		(void)r;
	}
}
