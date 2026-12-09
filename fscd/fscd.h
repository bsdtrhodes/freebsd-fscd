#ifndef FSCD_H
#define FSCD_H
#endif /* FSCD_H */

#include <sys/types.h>
#include <sys/queue.h>
#include <stdint.h>


/* Useful macro defines. */
#define PKG_SYSCONFDIR "/usr/local/etc/"
#define SOCK_PATH _PATH_VARRUN"fscd.sock"
#define PID_FILE _PATH_VARRUN"fscd.pid"
#define CONF_FILE PKG_SYSCONFDIR"fscd.conf"
#define SERVICE "service"
#define STATUS "onestatus"
/* restart is more reliable than just start. */
#define START "restart"
#define JEXEC "jexec"
#define VERSION "1.4"

struct procdata {
	pid_t pid;
	pid_t ppid;
	pid_t sid;
	pid_t pgid;
};

struct service {
	uint64_t svs_id;
	char *svname;
	char *jailname;
	char *pidfile;
	int restarting;
	int retry_int;
	int retry_cnt;
	struct procdata my_procdata;
	SLIST_ENTRY(service) next;
};
SLIST_HEAD(service_list_head, service);

struct retry_entry {
	uint64_t svs_id;
	unsigned int wait;
	unsigned int retries_left;
	struct timespec next_attempt;
	SLIST_ENTRY(retry_entry) next;
};
SLIST_HEAD(retry_queue, retry_entry);

struct fscd_cfg {
	struct service_list_head service_list;
	struct retry_queue retry_queue;
	pthread_mutex_t service_mtx;
	pthread_cond_t retry_cv;
	pthread_t service_thr;
	pthread_t retry_thr;
	int kq;
	int service_thr_int;
	int shutdown;
	uint64_t next_svs_id;
};

/* Inside of helpers.c: */
const char *display_or_na(const char *);
void free_service(struct service *);
int fscd_cmp(const char *, const char *);
int get_int(const char *);
void printlog(int, const char *, ...);
int valid_noun(const char *);

/* Inside of query.c: */
struct service *get_service_by_name(struct fscd_cfg *, const char *);
struct service *get_service_by_jail(struct fscd_cfg *, const char *,
    const char *);
struct service *get_service_by_id(struct fscd_cfg *, uint64_t);
struct retry_entry *get_retry_by_id(struct fscd_cfg *, uint64_t);
struct procdata fill_svs_procinfo(struct service *);
pid_t get_pid_fromjail(const char *, const char *);
pid_t get_pid_fromfile(const char *);
pid_t get_pid_fromservice(const char *);
pid_t get_pid(const char *);
