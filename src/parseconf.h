#ifndef  _PARSE_CONF_H_
#define _PARSE_CONF_H_

/*加载配置文件*/
void parseconf_load_file(const char *path);
/* 加载完成后检查配置项之间的一致性，不合法则报错退出 */
void parseconf_validate(void);
/*将配置项加载到相应变量*/
void parseconf_load_setting(const char *setting);


#endif /*_PARSE_CONF_H_*/