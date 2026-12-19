#include "parseconf.h"
#include "sckutil.h"
#include "tunable.h"
#include "str.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>

/* 布尔类型配置项 */
static struct parseconf_bool_setting
{
	const char *p_setting_name;
	int *p_variable;
}
parseconf_bool_array[] =
{
	{ "pasv_enable", &tunable_pasv_enable },
	{ "port_enable", &tunable_port_enable },
	{ "chroot_local_user", &tunable_chroot_local_user },
	{ "check_shell", &tunable_check_shell },
	{ "syslog_enable", &tunable_syslog_enable },
	{ NULL, NULL }
};

/* 无符号整数类型配置项 */
static struct parseconf_uint_setting
{
	const char *p_setting_name;
	unsigned int *p_variable;
}
parseconf_uint_array[] =
{
	{ "listen_port", &tunable_listen_port },
	{ "max_clients", &tunable_max_clients },
	{ "max_per_ip",  &tunable_max_per_ip },
	{ "accept_timeout", &tunable_accept_timeout },
	{ "connect_timeout", &tunable_connect_timeout },
	{ "idle_session_timeout", &tunable_idle_session_timeout },
	{ "data_connection_timeout", &tunable_data_connection_timeout },
	{ "local_umask", &tunable_local_umask },
	{ "upload_max_rate", &tunable_upload_max_rate },
	{ "download_max_rate", &tunable_download_max_rate },
	{ "max_login_attempts", &tunable_max_login_attempts },
	{ "pasv_min_port", &tunable_pasv_min_port },
	{ "pasv_max_port", &tunable_pasv_max_port },
	{ NULL, NULL }
};

/* 字符串类型配置项 */
static struct parseconf_str_setting
{
	const char *p_setting_name;
	const char **p_variable;
}
parseconf_str_array[] =
{
	{ "listen_address", &tunable_listen_address },
	{ "deny_file", &tunable_deny_file },
	{ NULL, NULL }
};

static void conf_fatal(const char *what, const char *key)
{
	fprintf(stderr, "tinyftpd: %s in config file for: %s\n", what, key);
	exit(EXIT_FAILURE);
}

/* 去掉字符串两端的空白字符（原地） */
static char *str_strip(char *s)
{
	char *end;

	while (isspace((unsigned char)*s))
	{
		s++;
	}
	end = s + strlen(s);
	while (end > s && isspace((unsigned char)end[-1]))
	{
		*--end = '\0';
	}
	return s;
}

void parseconf_load_file(const char *path)
{
	FILE *fp = fopen(path, "r");
	if (fp == NULL)
	{
		fprintf(stderr, "tinyftpd: cannot open config file %s: %s\n", path, strerror(errno));
		exit(EXIT_FAILURE);
	}

	char setting_line[1024];
	while (fgets(setting_line, sizeof(setting_line), fp) != NULL)
	{
		/* 行太长（没有读到换行且没到文件尾）：拒绝，避免被截断后误解析 */
		size_t len = strlen(setting_line);
		if (len == sizeof(setting_line) - 1 && setting_line[len - 1] != '\n')
		{
			fprintf(stderr, "tinyftpd: config line too long\n");
			exit(EXIT_FAILURE);
		}

		char *line = str_strip(setting_line);
		if (line[0] == '\0' || line[0] == '#')
		{
			continue;
		}
		parseconf_load_setting(line);
	}

	fclose(fp);
}

static unsigned int parse_uint(const char *key, const char *value)
{
	char *end = NULL;
	unsigned long long num;
	int base = 10;

	/* 以 0 开头且长度大于 1 的按八进制处理（例如 umask 077） */
	if (value[0] == '0' && value[1] != '\0')
	{
		base = 8;
	}
	if (!isdigit((unsigned char)value[0]))
	{
		conf_fatal("invalid number", key);
	}
	errno = 0;
	num = strtoull(value, &end, base);
	if (errno != 0 || *end != '\0' || num > UINT_MAX)
	{
		conf_fatal("invalid or out-of-range number", key);
	}
	return (unsigned int)num;
}

void parseconf_load_setting(const char *setting)
{
	char key[128];
	char raw_value[256];

	/* 以第一个 '=' 切分；键和值都做长度限制 */
	if (strchr(setting, '=') == NULL)
	{
		conf_fatal("missing '='", setting);
	}
	str_split(setting, key, sizeof(key), raw_value, sizeof(raw_value), '=');

	char *k = str_strip(key);
	char *value = str_strip(raw_value);
	if (strlen(value) == 0)
	{
		conf_fatal("missing value", k);
	}

	for (const struct parseconf_str_setting *s = parseconf_str_array; s->p_setting_name; s++)
	{
		if (strcmp(k, s->p_setting_name) == 0)
		{
			if (strcmp(k, "listen_address") == 0)
			{
				struct in_addr tmp;
				if (inet_pton(AF_INET, value, &tmp) != 1)
				{
					conf_fatal("invalid IPv4 address", k);
				}
			}
			*(s->p_variable) = strdup(value);
			if (*(s->p_variable) == NULL)
			{
				conf_fatal("out of memory", k);
			}
			return;
		}
	}

	for (const struct parseconf_bool_setting *b = parseconf_bool_array; b->p_setting_name; b++)
	{
		if (strcmp(k, b->p_setting_name) == 0)
		{
			int result = yesno_to_int(value);
			if (result == -1)
			{
				conf_fatal("value error", k);
			}
			*(b->p_variable) = result;
			return;
		}
	}

	for (const struct parseconf_uint_setting *u = parseconf_uint_array; u->p_setting_name; u++)
	{
		if (strcmp(k, u->p_setting_name) == 0)
		{
			*(u->p_variable) = parse_uint(k, value);
			return;
		}
	}

	conf_fatal("unknown setting", k);
}

void parseconf_validate(void)
{
	if (tunable_listen_port > 65535)
	{
		conf_fatal("port out of range", "listen_port");
	}
	if (tunable_pasv_min_port > 65535 || tunable_pasv_max_port > 65535)
	{
		conf_fatal("port out of range", "pasv_min_port/pasv_max_port");
	}
	if ((tunable_pasv_min_port == 0) != (tunable_pasv_max_port == 0)
		|| tunable_pasv_min_port > tunable_pasv_max_port)
	{
		conf_fatal("pasv_min_port and pasv_max_port must both be set, with min <= max", "pasv_min_port/pasv_max_port");
	}
	if (tunable_local_umask > 0777)
	{
		conf_fatal("invalid umask", "local_umask");
	}
}
