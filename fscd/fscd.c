/*-
 * Copyright (c) 2009-2026 Tom Rhodes. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistribution of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 * 2. Redistribution in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 * $Id: fscd.c 2076 2014-10-05 01:24:54Z bsdtrhodes $
 */

/*
 * fscd - FreeBSD Services Control Daemon.  Monitors services through
 * kqueue and attempts to restart them if they should terminate.
 */

#include <sys/cdefs.h>
#if defined(__FreeBSD__)
__FBSDID("$FreeBSD$");
#endif

#include <sys/types.h>
#include <sys/queue.h>
#include <sys/event.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/jail.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/user.h>
#include <sys/time.h>
#include <sys/wait.h>

#include <ctype.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <jail.h>
#include <kvm.h>
#include <limits.h>
#include <paths.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#if defined(__FreeBSD__)
#include <libutil.h>
#else
#include <util.h>
#endif

/* Portability to pkgsrc. */
#ifndef SYSCONFDIR
#define SYSCONFDIR "/etc/"
#endif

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

/*
 * Work with shutdown requests to allow shutdown notifications.
 */
static atomic_int fshutdown = ATOMIC_VAR_INIT(0);

/*
 * Protocol definitions, headers, and tlv formats.
 * Much of this could go into a ../common directory but why
 * under complicate something I worked so hard to complicate?
 * I think 64 KiB is a safe bet here. Even 32-bit ARM (from
 * my reading) size_t can handle 64 KiB comfortably ...
 */
#define SVS_PROTO_VER 1
#define SVS_MAX_MSG 65536

/* Action enum */
enum svsverb {
	VENABLE = 1,
	VDISABLE = 2,
	VRESUME = 3,
	VSTATUS = 4,
	VSHUTDOWN = 5
};

/* Service details */
enum svs_fields {
	SVS_NAME = 1,
	SVS_PIDFILE = 2,
	SVS_JAIL = 3,
	SVS_RETRYINT = 4,
	SVS_RETRYCNT = 5
};

/* Response enum */
enum svs_response_type {
	SVS_STATUS_SUCCESS = 1,
	SVS_STATUS_FAILURE = 2,
	SVS_STATUS_INVALID_VERSION = 3,
	SVS_STATUS_INVALID_PACKET = 4,
	SVS_STATUS_INVALID_TLV = 5,
	SVS_STATUS_UNKNOWN_COMMAND = 6,
	SVS_STATUS_UNKNOWN_TLV = 7,
	SVS_STATUS_SERVICE_NOT_FOUND = 8,
	SVS_STATUS_SERVICE_EXISTS = 9,
	SVS_STATUS_INTERNAL_ERROR = 10
};

/* Service header */
struct svs_header {
	uint32_t version;
	uint32_t action;
	uint32_t length;
};

/* Service datagram */
struct svs_tlv {
	uint32_t type;
	uint32_t length;
};

/* Service response (to fscadm) */
struct svs_response {
	uint32_t version;
	uint32_t status;
	uint32_t length;
};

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

struct restart_params {
	struct fscd_cfg *config;
	uint64_t svs_id;
};

#if defined(__FreeBSD__)
	static struct pidfh *pfh = NULL;
#endif

static int daemonize = 0;
static char *socketname = NULL;
static char *pidfilename = NULL;
static char *conffile = NULL;

static void fscd_shutdown(int);
static int readconf(struct fscd_cfg *);
static char *provide_status(struct fscd_cfg *, uint32_t *);
static int handle_restart(struct fscd_cfg *, uint64_t);
static int handle_waiting(struct fscd_cfg *, uint64_t);
static void usage(void);
static void version(void);
static void *connect_monitor(void *);
static char *pkt_switcher(struct fscd_cfg *, const char *, size_t, size_t *);
static char *responder(uint32_t *, const char *, size_t, size_t *);
static char *do_enable(struct fscd_cfg *, const char *, size_t, size_t,
    uint32_t *);
static char *do_disable(struct fscd_cfg *, const char *, size_t, size_t,
    uint32_t *);
static char *do_resume(struct fscd_cfg *, const char *, size_t, size_t,
    uint32_t*);
static char *do_shutdown(struct fscd_cfg *, uint32_t *);
static struct procdata fill_svs_procinfo(struct service *);
static void *wait_restart(void *);
static void handle_queue(struct fscd_cfg *, struct kevent *);
static void handle_sig(int);
static void ignore_sig(int);
static void printlog(int, const char *, ...);
static int process_exited(const int);
static int service_registered(struct fscd_cfg *, uint64_t);
static int service_running(struct service *);
static struct service *make_service(const char *);
static int start_service(struct service *);
static int register_service(struct fscd_cfg *, struct service *);
static int unregister_service(struct fscd_cfg *, uint64_t);
static int kqueue_service(struct fscd_cfg *, struct service *);
static int kq_unregister(struct fscd_cfg *, pid_t);
static int retry_service(struct fscd_cfg *, uint64_t);
static int remove_retry(struct fscd_cfg *, uint64_t);
static void *retry_worker(void *);
static int run_restart_command(struct fscd_cfg *, uint64_t);
static int get_int(const char *);
static struct service *get_service_by_name(struct fscd_cfg *, const char *);
static struct service *get_service_by_jail(struct fscd_cfg *, const char *,
    const char *);
static struct service *get_service_by_id(struct fscd_cfg *, uint64_t);
static struct retry_entry *get_retry_by_id(struct fscd_cfg *, uint64_t);
static const char *display_or_na(const char *);
static int fscd_cmp(const char *, const char *);
static pid_t get_pid_fromjail(const char *, const char *);
static pid_t get_pid_fromfile(const char *);
static pid_t get_pid_fromservice(const char *);
static pid_t get_pid(const char *);
static int valid_noun(const char *);
static void free_service(struct service *);

/*
 * Do all the things a main() should do. Begin by doing our important
 * checks and setting ourselves up for success. Also, set up our environment,
 * such as threads, socket, listeners, lists, queues, check for a config
 * file, etc.. While obvious, this mini list here is just to remind myself
 * of things I need to clean up (free) and give main() some kind of
 * meaningful comment.
 */
int
main(int argc, char *argv[])
{
	int newevent, ch, force, error;
	struct fscd_cfg config;
	struct service svs;
	struct kevent kq_events;
	struct stat nb_stat;
	char errorstr[LINE_MAX];
	pthread_condattr_t retry_attr;
	int verbosity = 1;

	/* Check arguments */
	while ((ch = getopt(argc, argv, "Vdvfp:s:c:")) != -1)
		switch (ch) {
			case 'V': /* Print version string. */
				version();
				break;
			case 'd': /* Daemonize. */
				daemonize = 1;
				break;
			case 'c': /* Change config file */
				if (asprintf(&conffile, "%s", optarg) <= 0)
					err(1, "asprintf");
				break;
			case 'v': /* Verbosity. */
				++verbosity;
				break;
			case 'f': /* Force overwrite. */
				force = 1;
				break;
			case 'p': /* Change pidfile. */
				if (asprintf(&pidfilename, "%s", optarg) <= 0)
					err(1, "asprintf");
				break;
			case 's': /* Change socketname. */
				if (asprintf(&socketname, "%s", optarg) <= 0)
					err(1, "asprintf");
				break;
			default:
				usage();
				break;
		}
	argc -= optind;
	argv += optind;

	/*
	 * Verbosity 1 is the default as I felt it important to log
	 * notices, such as restarts and retry counts, which are not
	 * errors but important enough to write log entries. It can
	 * be altered through the documented option.
	 */
	switch (verbosity) {
		case 0:
			setlogmask(LOG_UPTO(LOG_WARNING));
			break;
		case 1:
			setlogmask(LOG_UPTO(LOG_NOTICE));
			break;
		case 2:
			setlogmask(LOG_UPTO(LOG_INFO));
			break;
		default:
			setlogmask(LOG_UPTO(LOG_DEBUG));
			break;
	}

	/* Initialization phase (paths and files). */
	if (!socketname && asprintf(&socketname, "%s", SOCK_PATH) < 0)
		err(1, "asprintf");
	if (!conffile && asprintf(&conffile, "%s", CONF_FILE) < 0)
		err(1, "asprintf");

	if (stat(PID_FILE, &nb_stat) == 0)
		errx(1, "A pidfile exists: %s, not starting.", PID_FILE);
	else if (errno != ENOENT)
		err(1, "Unable to stat pidfile: %s", PID_FILE);

	if (lstat(socketname, &nb_stat) == 0) {
		if (!force)
			errx(1, "Socket exists: %s, specify -f to overwrite.",
			    socketname);
		if (unlink(socketname) == -1)
			err(1, "Deleting old socket.");
	} else if (errno != ENOENT) {
		err(1, "Unable to stat socket: %s.", socketname);
	}

	/* Lacking a config file is not fatal. */
	if (stat(conffile, &nb_stat) == -1) {
		warnx("Configuration file: %s, does not exist. Services "
		    "need added manually.", conffile);
		printlog(LOG_NOTICE, "Configuration file: %s not found, no "
		    "services will be added during start up.", CONF_FILE);
	}

#if defined(__FreeBSD__)
	if ((pfh = pidfile_open(pidfilename, 0644, NULL)) == NULL)
		err(1, "pidfile_open");
#endif

	if (daemonize && daemon(0, 0) == -1)
		err(1, "daemon");

#if defined(__FreeBSD__)
	if (pidfile_write(pfh) == -1)
		err(1, "pidfile_write");
#else
	if (pidfile(NULL) == -1)
		err(1, "pidfile");
#endif

	memset(&config, 0, sizeof(config));
	memset(&svs, 0, sizeof(svs));
	SLIST_INIT(&config.service_list);
	SLIST_INIT(&config.retry_queue);
	config.kq = kqueue();
	config.next_svs_id = 0;
	config.shutdown = 0;
	if (config.kq == -1)
		err(1, "kqueue");
	if ((error = pthread_mutex_init(&config.service_mtx, NULL)))
		errc(1, error, "pthread_mutex_init");
	if ((error = pthread_condattr_init(&retry_attr)) != 0)
		errc(1, error, "pthread_condattr_init");
	if ((error = pthread_condattr_setclock(&retry_attr,
	    CLOCK_MONOTONIC)) != 0)
		errc(1, error, "pthread_condattr_setclock");

	error = pthread_cond_init(&config.retry_cv, &retry_attr);
	pthread_condattr_destroy(&retry_attr);
	if (error != 0)
		errc(1, error, "pthread_cond_init");

	/* set up signal handler */
	signal(SIGPIPE, ignore_sig);

	signal(SIGHUP, handle_sig);
	signal(SIGINT, handle_sig);
	signal(SIGALRM, handle_sig);
	signal(SIGTERM, handle_sig);
	signal(SIGXCPU, handle_sig);
	signal(SIGXFSZ, handle_sig);
	signal(SIGVTALRM, handle_sig);
	signal(SIGUSR1, handle_sig);
	signal(SIGUSR2, handle_sig);

	printlog(LOG_NOTICE, "Starting ...");

	if ((error = pthread_create(&config.service_thr, NULL,
	    connect_monitor, &config)) != 0)
		errc(1, error, "pthread_create");
	if ((error = pthread_create(&config.retry_thr, NULL, retry_worker,
	    &config)) != 0)
		errc(1, error, "pthread_create retry_worker");

	/* Read configuration */
	readconf(&config);

	printlog(LOG_INFO, "Monitoring processes...");

	while (1) {
		newevent = kevent(config.kq, NULL, 0, &kq_events, 1, NULL);
		if (newevent == 1) {
			handle_queue(&config, &kq_events);
		} else if (newevent == -1) {
			if (strerror_r(errno, errorstr, sizeof errorstr))
				printlog(LOG_ERR, "kevent: Received error.");
			else
				printlog(LOG_ERR, "kevent: %s", errorstr);
		}
	}
	return EXIT_SUCCESS;
}

/*
 * Called when an event occurred. Check event and take action.
 */
static void
handle_queue(struct fscd_cfg *config, struct kevent *kq_events)
{
	int status, pretcode, retval;
	uint64_t mysvsid;
	struct service *svs, *svs_found;

	svs_found = NULL;

	if (! (kq_events->fflags & NOTE_EXIT))
		return;

	/*
	 * Locate the service owning the PID that exited. Grab the
	 * ID, and do the stuff.
	 */
	pthread_mutex_lock(&config->service_mtx);
	SLIST_FOREACH(svs, &config->service_list, next) {
		if (kq_events->ident == (uintptr_t)svs->my_procdata.pid) {
			svs_found = svs;
			mysvsid = svs->svs_id;
			break;
		}
	}

	if (svs_found == NULL) {
		pthread_mutex_unlock(&config->service_mtx);
		return;
	}

	if (svs_found->restarting) {
		pthread_mutex_unlock(&config->service_mtx);
		return;
	}

	status = kq_events->data;
	if (WIFSIGNALED(status)) {
		printlog(LOG_ERR, "%s caught signal %d and exited",
		    svs_found->svname, WTERMSIG(status));
		pretcode = process_exited(status);
	} else if (WIFEXITED(status)) {
		printlog(LOG_ERR, "%s exited with status %d",
		    svs_found->svname, WEXITSTATUS(status));
		pretcode = 0;
	} else {
		pthread_mutex_unlock(&config->service_mtx);
		return;
	}

	svs_found = get_service_by_id(config, mysvsid);

	if (svs_found == NULL) {
		pthread_mutex_unlock(&config->service_mtx);
		return;
	}

	/*
	 * Use the found ID to manage the start process.
	 */
	if (pretcode == 1) {
		retval = handle_restart(config, mysvsid);
		if (retval == 0) {
			svs_found = get_service_by_id(config, mysvsid);
			if (svs_found != NULL) {
				printlog(LOG_ERR, "Service: %s was "
				   "was restarted successfully.",
				   svs_found->svname);
			}
		pthread_mutex_unlock(&config->service_mtx);
		return;
		}

		if (retval == 1 || retval == -2) {
			pthread_mutex_unlock(&config->service_mtx);
			return;
		}
	}

	if (pretcode == 0) {
		if (handle_waiting(config, mysvsid) == 0)
			printlog(LOG_NOTICE, "Service: %s is waiting for "
			    "a restart.", svs_found->svname);
	} else {
		if (retry_service(config, mysvsid) != 0) {
			svs_found = get_service_by_id(config, mysvsid);
			if (svs_found == NULL) {
				printlog(LOG_ERR, "Service with ID: %ju "
				    "went away while scheduling a restart.",
				    (uintmax_t)mysvsid);
			}
		}
	}

	pthread_mutex_unlock(&config->service_mtx);
	return;
}

/*
 * Determine the status of the exited process. If it is a signal which is likely
 * to be user-issued, return 0, 1 otherwise.
 */
static int
process_exited(int status)
{
	switch (WTERMSIG(status)) {
		case SIGINT:
		case SIGKILL:
		case SIGTERM:
		case SIGUSR1:
		case SIGUSR2:
			return 0;
		default:
			return 1;
	}
}

/*
 * Execute the restart command for a specific service.
 * This purposely does not modify the service list
 * or the PID lists.
 *
 * Returns 0 if the command ran successfully.
 * Returns -1 if a failure occurred.
 *
 * It is the responsibility of the caller to drop the lock before calling
 * this function and then re-acquire the lock to be sure the service had
 * not gone away, check the restarting value to prevent multiple calls
 * to service, and do other safety checks.
 */
static int
run_restart_command(struct fscd_cfg *config, uint64_t mysvsid)
{
	struct service *svs;
	char errorstr[LINE_MAX], pinput[LINE_MAX];
	char *cmdstr, *svname, *jailname;
	FILE *pp;
	int retcode;

	svname = jailname = NULL;

	pthread_mutex_lock(&config->service_mtx);
	svs = get_service_by_id(config, mysvsid);
	pthread_mutex_unlock(&config->service_mtx);

	if (svs == NULL) {
		printlog(LOG_ERR, "Service with ID %ju went missing "
		    "prior to restart.\n", (uintmax_t)mysvsid);
		return -1;
	}

	/* Let's get local! Go local? Loca! */
	svname = strdup(svs->svname);
	if (svs->jailname != NULL)
		jailname = strdup(svs->jailname);


	/* Start in a jail, anyone? */
	if (jailname == NULL) {
		if (asprintf(&cmdstr, SERVICE " %s " START, svname) < 0) {
			printlog(LOG_ERR, "Could not build restart command "
			    "for service: %s.", svname);
			free(svname);
			return -1;
		}
	} else {
		if (asprintf(&cmdstr, SERVICE " -j %s %s " START, jailname,
		    svname) < 0) {
			printlog(LOG_ERR, "Could not build restart command "
			    "for service: %s in jail: %s.\n", svname,
			    jailname);
			free(jailname);
			free(svname);
			return -1;
		}
	}

	pp = popen(cmdstr, "r");
	free(cmdstr);
	if (pp == NULL) {
		if (strerror_r(errno, errorstr, sizeof(errorstr)) == 0)
			printlog(LOG_ERR, "popen failed for service: %s: %s.",
			    svname, errorstr);
		else
			printlog(LOG_ERR, "popen failed for service: %s",
			    svname);
		free(jailname);
		free(svname);
		return -1;
	}

	while (fgets(pinput, sizeof(pinput), pp) != NULL) {
		if (strstr(pinput, "_enable to YES in /etc/rc.conf.") != NULL) {
			(void)pclose(pp);
			free(jailname);
			free(svname);
			return -1;
		}
	}

	free(jailname);
	free(svname);
	retcode = pclose(pp);
	if (retcode == -1 || !WIFEXITED(retcode) || WEXITSTATUS(retcode) != 0)
		return -1;

	return 0;
}

/*
 * Called when a service died. Restart the service.
 *
 * Returns 0 if the restart was successful.
 * Returns 1 if the service was already restarting.
 * Returns -1 if the restart failed.
 * Returns -2 if the service was not found (removed from fscd).
 *
 * The caller must hold service_mtx, returns with service_mtx held.
 */
static int
handle_restart(struct fscd_cfg *config, uint64_t mysvsid)
{
	struct service *svs;
	struct procdata myprocs;
	int ret;

	myprocs.pid = -1;

	/*
	 * Find the service while the mutex is held.
	 */
	svs = get_service_by_id(config, mysvsid);

	if (svs == NULL) {
		printlog(LOG_NOTICE, "Service is no longer registered. "
		    "The restart was canceled.");
		return -2;
	}

	if (svs->restarting != 0) {
		printlog(LOG_NOTICE, "Service: %s was already restarting "
		    "and will not be restarted now.", svs->svname);
		return 1;
	}

	/*
	 * If ret returns -1, it's an error. If we get 0, it was
	 * successful. The "restarting == 1" check was already
	 * done.
	 */
	svs->restarting = 1;
	pthread_mutex_unlock(&config->service_mtx);
	ret = run_restart_command(config, mysvsid);
	pthread_mutex_lock(&config->service_mtx);

	/* Find the service again, the pointer may have become stale. */
	svs = get_service_by_id(config, mysvsid);

	if (svs == NULL) {
		printlog(LOG_NOTICE, "Service is no longer "
		    "registered after restart attempt.");
		return -2;
	}

	/* Check our cmd run */
	if (ret == -1) {
		printlog(LOG_ERR, "Service: %s could not be "
		    "restarted. If any retry attempts exist, a "
		    "retry will be attempted.", svs->svname);
		svs->restarting = 0;
		return -1;
	}

	/*
	 * If we are here, the restart succeeded. Refresh the PID
	 * list and register the monitoring while the mutex hold remains.
	 * Note that sleeping for ten seconds is rather arbitrary, but
	 * but it prevents a race where the pidfile may not exist yet
	 * and, in a jail, we get the host's version. Maybe this is a
	 * bug elsewhere as we should get -1 then. :(
	 */
	sleep(10);
	myprocs = fill_svs_procinfo(svs);
	if (myprocs.pid <= 0) {
		printlog(LOG_ERR, "Could not get PIDS for service: %s.",
		    svs->svname);
		svs->restarting = 0;
		return -1;
	}

	svs->my_procdata = myprocs;

	if (kqueue_service(config, svs) != 0) {
		printlog(LOG_ERR, "Could not monitor service: %s.",
		    svs->svname);
		svs->restarting = 0;
		return -1;
	}

	/*
	 * Return service to a "not restarting" state, free memory, and return.
	 */
	svs->restarting = 0;
	return 0;
}

/*
 * Call the waiting function when a daemon died by user's hand.
 */
static int
handle_waiting(struct fscd_cfg *config, uint64_t mysvsid)
{
	pthread_t tmpthr;
	struct restart_params *inputv;
	int error;

	inputv = malloc(sizeof(*inputv));
	if (inputv == NULL) {
		printlog(LOG_ERR, "Could not allocate memory for "
		    "restart parameters.");
		return -1;
	}

	inputv->config = config;
	inputv->svs_id = mysvsid;

	error = pthread_create(&tmpthr, NULL, wait_restart, inputv);
	if (error != 0) {
		free(inputv);
		return -1;
	}

	/* If the thread is never joined, detach. */
	error = pthread_detach(tmpthr);
	if (error != 0) {
		printlog(LOG_ERR, "Could not detach restart thread: %s.",
		    strerror(error));
		/*
		 * Try to prevent a resource leak. Though I have been a
		 * little hesitant to do this because pthread_join() will
		 * block until termination, possibly through the entire
		 * wait_restart() process. It is probably a very rare thing
		 * that could happen in this situation, but it can happen.
		 */
		error = pthread_join(tmpthr, NULL);
		if (error != 0) {
			printlog(LOG_ERR, "Could not join restart thread: %s",
			    strerror(error));
			return -1;
		}
	}

	return 0;
}

/*
 * Wait a certain amount of time before attempting to restart the service.
 */
static void *
wait_restart(void *var)
{
	struct restart_params *inputv;
	struct service *svs;
	struct procdata myprocs;
	int retries;

	inputv = var;
	myprocs.pid = -1;

	/* Get the service we are working with and release the lock. */
	pthread_mutex_lock(&inputv->config->service_mtx);
	svs = get_service_by_id(inputv->config, inputv->svs_id);

	if (svs == NULL) {
		printlog(LOG_ERR, "Service ID: %ju was removed "
		    "while waiting for a restart.",
		    (uintmax_t)inputv->svs_id);
		pthread_mutex_unlock(&inputv->config->service_mtx);
		free(inputv);
		return NULL;
	}

	for (retries = svs->retry_cnt; retries > 0; retries--) {
		/* Wait for the service to restart. */
		pthread_mutex_unlock(&inputv->config->service_mtx);
		sleep(10);
		pthread_mutex_lock(&inputv->config->service_mtx);
		svs = get_service_by_id(inputv->config, inputv->svs_id);

		if (svs == NULL) {
			printlog(LOG_NOTICE, "Service with ID: %ju "
			    "went missing while waiting for restart.",
			    (uintmax_t)inputv->svs_id);
			pthread_mutex_unlock(&inputv->config->service_mtx);
			free(inputv);
			return NULL;
		}

		myprocs = fill_svs_procinfo(svs);
		if (myprocs.pid > 0) {
			if (kqueue_service(inputv->config, svs) != 0) {
				printlog(LOG_ERR, "Could not monitor "
				    "service.");
				continue;
			} else {
				printlog(LOG_INFO, "Service: %s was "
				    "restarted, but not by me.",
				    svs->svname);
			}
			pthread_mutex_unlock(&inputv->config->service_mtx);
			free(inputv);
			return NULL;
		}
		svs->my_procdata = myprocs;
	}
	pthread_mutex_unlock(&inputv->config->service_mtx);

	/*
	 * The service did not come back on its own.  Look it up again under
	 * the lock (it may have been removed while we slept) and restart it.
	 */
	pthread_mutex_lock(&inputv->config->service_mtx);
	svs = NULL;
	svs = get_service_by_id(inputv->config, inputv->svs_id);

	/*
	 * Using inputv->svs_id is surely be safe here, owned by this worker
	 * thread, and is independent of the service list. It remains valid
	 * while handle_restart() drops and reacquires service_mtx.
	 */
	if (svs == NULL) {
		printlog(LOG_ERR, "Service ID: %ju was removed from monitoring "
		    "while I was waiting for it to restart.",
		    (uintmax_t)inputv->svs_id);
		pthread_mutex_unlock(&inputv->config->service_mtx);
		free(inputv);
		return NULL;
	}

	if (handle_restart(inputv->config, inputv->svs_id) == 0) {
		printlog(LOG_NOTICE, "Service ID %ju was restarted.",
		    (uintmax_t)inputv->svs_id);
	} else {
		if (retry_service(inputv->config, inputv->svs_id) != 0) {
			printlog(LOG_ERR, "Service: %ju could not be scheduled "
			    " for retry", (uintmax_t)inputv->svs_id);
		}
	}
	pthread_mutex_unlock(&inputv->config->service_mtx);
	free(inputv);
	return NULL;
}

/*
 * Schedule a failed restart for a retry.
 * The caller must hold service_mtx.
 * Return 0 if a retry is pending, -1 if the service allocation
 * fails, or was unregistered (and not found).
 */
static int
retry_service(struct fscd_cfg *config, uint64_t mysvsid)
{
	struct retry_entry *entry;
	struct service *svs;

	svs = get_service_by_id(config, mysvsid);

	if (svs == NULL) {
		printlog(LOG_NOTICE, "Service: is no longer registered. "
		    "A retry will not be scheduled.");
		    return -1;
	}

	if (svs->restarting) {
		printlog(LOG_NOTICE, "Service: %s is already restarting. "
		    "A retry will not be scheduled at this time.",
		        svs->svname);
		return 0;
	}

	/* We already have an entry, chill, we got this. */
	SLIST_FOREACH(entry, &config->retry_queue, next) {
		if (entry->svs_id == mysvsid) {
			return 0;
		}
	}

	entry = calloc(1, sizeof(*entry));
	if (entry == NULL) {
		printlog(LOG_ERR, "Unable to allocate retry entry "
		    "for service ID: %ju.", (uintmax_t)mysvsid);
		return -1;
	}

	entry->svs_id = mysvsid;
	entry->wait = svs->retry_int;
	entry->retries_left = svs->retry_cnt;
	if (clock_gettime(CLOCK_MONOTONIC, &entry->next_attempt) == -1) {
		printlog(LOG_ERR, "Could not get monotonic time for "
		    "service ID: %ju.", (uintmax_t)mysvsid);
		free(entry);
		return -1;
	}

	/* Add to restart queue, log the information. */
	entry->next_attempt.tv_sec += entry->wait;
	SLIST_INSERT_HEAD(&config->retry_queue, entry, next);
	printlog(LOG_NOTICE, "Service: %s was submitted to the restart "
	    "queue. First retry in %u seconds.", svs->svname, entry->wait);
	pthread_cond_signal(&config->retry_cv);

	return 0;
}

/*
 * Remove a service from retry. Used for both "disable" and for
 * retry exhaustion.
 *
 * The caller of this function must hold service_mtx
 * Returns 0 if the service is removed
 * Returns 1 if the service is not found.
 */
static int
remove_retry(struct fscd_cfg *config, uint64_t mysvsid)
{
	struct retry_entry *entry;

	SLIST_FOREACH(entry, &config->retry_queue, next) {
		if (entry->svs_id == mysvsid)
			break;
	}

	if (entry != NULL) {
		SLIST_REMOVE(&config->retry_queue, entry, retry_entry, next);
		free(entry);
		pthread_cond_signal(&config->retry_cv);
		return 0;
	}
	return 1;
}

/*
 * Process scheduled retries.
 * The worker holds service_mtx while checking the retry queue and attempting
 * a restart. In handle_restart(), service_mtx is unlocked while calling out
 * to service(8), but we call it with the lock held.
 */
static void *
retry_worker(void *var)
{
	struct fscd_cfg *config;
	struct retry_entry *entry;
	struct retry_entry *due_entry;
	struct service *svs;
	struct timespec now;
	int clock_error, error, ret;
	uint64_t entryid;

	config = var;
	for (;;) {
		pthread_mutex_lock(&config->service_mtx);
		clock_error = 0;

		/*
		 * Find a service with the earliest deadline.
		 * Recheck after every wake up.
		 */
		for (;;) {
			if (config->shutdown) {
				pthread_mutex_unlock(&config->service_mtx);
				printlog(LOG_NOTICE, "Shutdown requested. "
				    "Retry worker exiting.");
				return NULL;
			}
			if (SLIST_EMPTY(&config->retry_queue)) {
				error = pthread_cond_wait(&config->retry_cv,
				    &config->service_mtx);

				if (error != 0) {
					pthread_mutex_unlock(&config->
					    service_mtx);
					printlog(LOG_ERR, "pthread_cond_wait "
					    "failed: %s", strerror(error));
					return NULL;
				}
			}
			continue;

			due_entry = NULL;
			SLIST_FOREACH(entry, &config->retry_queue, next) {
				if (due_entry == NULL ||
				    entry->next_attempt.tv_sec <
				    due_entry->next_attempt.tv_sec ||
				    (entry->next_attempt.tv_sec ==
				    due_entry->next_attempt.tv_sec &&
				    entry->next_attempt.tv_nsec <
				    due_entry->next_attempt.tv_nsec))
				due_entry = entry;
			}

			if (clock_gettime(CLOCK_MONOTONIC, &now) == -1) {
				printlog(LOG_ERR, "Could not get monotonic "
				    "time.");
				clock_error = 1;
				break;
			}

			if (due_entry->next_attempt.tv_sec < now.tv_sec ||
			    (due_entry->next_attempt.tv_sec == now.tv_sec &&
			    due_entry->next_attempt.tv_nsec <= now.tv_nsec))
				break;

			error = pthread_cond_timedwait(&config->retry_cv,
			    &config->service_mtx, &due_entry->next_attempt);
			if (error != 0 && error != ETIMEDOUT) {
				pthread_mutex_unlock(&config->service_mtx);
				printlog(LOG_ERR, "pthread_cond_timedwait "
				    "failed: %s", strerror(error));
				return NULL;
			}
		}

		/*
		 * Don't process a retry if the clock check failed.
		 * Also, release the mutex before sleeping.
		 */
		if (clock_error) {
			pthread_mutex_unlock(&config->service_mtx);
			sleep(1);
			continue;
		}

		/*
		 * A due entry is processed while holding the mutex,
		 * and handle_restart() should be called while holding
		 * the mutex, it will drop and reacquire as needed before
		 * calling service(8). Perform checks here to be safe.
		 */
		svs = get_service_by_id(config, due_entry->svs_id);
		printlog(LOG_NOTICE, "Retrying service ID: %ju.",
		    (uintmax_t)due_entry->svs_id);

		if (svs == NULL) {
			printlog(LOG_ERR, "Failed to obtain service ID: "
			    "%ju for retry entry.", due_entry->svs_id);
			pthread_mutex_unlock(&config->service_mtx);
			sleep(1);
			continue;
		}

		/*
		 * Validate the return from handle_restart().
		 * If we receive 0, a reschedule is not needed.
		 * If we receive 1, it was already restarting, do not
		 * change restart counts.
		 * If we receive -1, it failed, continue to exhaust the counts.
		 */
		entryid = due_entry->svs_id;
		ret = handle_restart(config, entryid);

		/* Avoid a couple of potentially stale pointers. */
		entry = get_retry_by_id(config, entryid);
		svs = get_service_by_id(config, entryid);

		if (entry == NULL) {
			printlog(LOG_ERR, "Something happened to our service "
			    "or service restart entry while restarting.");
			pthread_mutex_unlock(&config->service_mtx);
			continue;
		}

		if (svs == NULL) {
			printlog(LOG_ERR, "Something happened to our service "
			    "or service restart entry while restarting.");
			pthread_mutex_unlock(&config->service_mtx);
			continue;
		}

		/* Check our returns. */
		if (ret == 0) {
			printlog(LOG_NOTICE, "%s restarted successfully",
			    svs->svname);
			(void)remove_retry(config, entry->svs_id);
			pthread_mutex_unlock(&config->service_mtx);
			continue;
		} else if (ret == 1) {
			printlog(LOG_NOTICE, "Service: %s was already "
			    "restarting.", svs->svname);
			due_entry = get_retry_by_id(config, entry->svs_id);

			/*
			 * A restart attempt in progress, move the deadline
			 * forward to prevent a possible busy loop while the
			 * other attempt is in progress. This is done as the
			 * loop finds the earliest deadline and if this
			 * particular deadline is in the past, the same
			 * entry is immediately eligible again, creating a
			 * loop.
			 */
			if (due_entry != NULL) {
				if (clock_gettime(CLOCK_MONOTONIC, &now) == -1) {
					printlog(LOG_ERR, "Could not get "
					    "monotonic clock time to defer "
					    "retry for service: %s.",
					    svs->svname);
					pthread_mutex_unlock(&config->
					    service_mtx);
					sleep(1);
					continue;
				}
				due_entry->next_attempt = now;
				due_entry->next_attempt.tv_sec +=
				   svs->retry_int;

			}
			pthread_mutex_unlock(&config->service_mtx);
			continue;
		} else if (ret == -2) {
			(void)remove_retry(config, entryid);
			pthread_mutex_unlock(&config->service_mtx);
			continue;
		}

		svs = get_service_by_id(config, entryid);

		if (svs == NULL) {
			(void)remove_retry(config, entryid);
			pthread_mutex_unlock(&config->service_mtx);
			continue;
		}

		/*
		 * Find our place again. The pointer may be stale.
		 */
		due_entry = get_retry_by_id(config, entryid);

		if (due_entry == NULL) {
			printlog(LOG_NOTICE, "Retry entry for service: %s "
			    "was removed while a restart was in progress.",
			    svs->svname);
			    pthread_mutex_unlock(&config->service_mtx);
			    continue;
		}
	
		/*
		 * In the future, this should consider the clock failure
		 * an explicit operational error.
		 */
		if (due_entry->retries_left >= 1) {
			if (clock_gettime(CLOCK_MONOTONIC, &now) == -1) {
				printlog(LOG_ERR, "Could not get monotonic "
				    "time to reschedule retry for service: "
				    "%s.", svs->svname);
				pthread_mutex_unlock(&config->service_mtx);
				sleep(1);
				continue;
			}

			due_entry->retries_left--;
			due_entry->next_attempt = now;
			due_entry->next_attempt.tv_sec += due_entry->wait;
			printlog(LOG_ERR, "Retry failed for %s, %u attempts "
			    "remaining.", svs->svname,
			    due_entry->retries_left);
		} else if (due_entry->retries_left == 0) {
			printlog(LOG_ERR, "Retries exhausted for %s.",
			    svs->svname);
			printlog(LOG_ERR, "An administrator should review "
			    "and consider removing and re-adding %s to "
			    "monitoring.", svs->svname);
			(void)(remove_retry(config, svs->svs_id));
			pthread_mutex_unlock(&config->service_mtx);
			continue;
		}

		pthread_mutex_unlock(&config->service_mtx);
	}
	return NULL;
}

/*
 * This helper function will return a service pointer and should
 * be called with the lock held. The returned service structure will
 * not point to a valid service if a service is not found.
 *
 * This function must be called with the lock held.
 */
static struct service *
get_service_by_name(struct fscd_cfg *config, const char *sname)
{
	struct service *tmpsvs;

	/*
	 * Check for service without jail. As noted elsewhere, a
	 * service is unique if the service name and jailname
	 * match OR no existing service with that name matches.
	 */
	SLIST_FOREACH(tmpsvs, &config->service_list, next) {
		if ((fscd_cmp(tmpsvs->svname, sname) == 0) &&
		    (tmpsvs->jailname == NULL))
			return tmpsvs;
	}

	/* If the service does not exist, svs->sname will be NULL. */
	return NULL;
}

/*
 * The jailname is a unique identifier that can make service lookup
 * a little more accurate if we start there. We may have a dozen entries
 * of a service, sshd, but it is probably running alone in a jail.
 *
 * This function must be called with the lock held.
 */
static struct service *
get_service_by_jail(struct fscd_cfg *config, const char *svname,
    const char *jail)
{
	struct service *tmpsvs;

	SLIST_FOREACH(tmpsvs, &config->service_list, next) {
		if ((fscd_cmp(tmpsvs->svname, svname) == 0) &&
		    (fscd_cmp(tmpsvs->jailname, jail) == 0))
			return tmpsvs;
	}
	/* SLIST set to NULL, this is safe. */
	return tmpsvs;
}

/*
 * Get service by ID will return a pointer to the service with
 * the given ID. This unique identifier is given when a service
 * is added to the list during the registration process and some
 * functions use it to speed up search requests.
 *
 * This function must be called with the lock held.
 */
static struct service *
get_service_by_id(struct fscd_cfg *config, uint64_t id)
{
	struct service *tmpsvs;

	SLIST_FOREACH(tmpsvs, &config->service_list, next) {
		if (tmpsvs->svs_id == id)
			return tmpsvs;
	}

	return tmpsvs;
}

/*
 * Get a retry entry by its known ID.
 *
 * This function must be called with the lock held.
 */
static struct retry_entry *
get_retry_by_id(struct fscd_cfg *config, uint64_t myretryid)
{
	struct retry_entry *entry;

	SLIST_FOREACH(entry, &config->retry_queue, next) {
		if (entry->svs_id == myretryid)
			return entry;
	}
	return NULL;
}

/*
 * Clean up a service, freeing memory and such.
 */
static void
free_service(struct service *svs)
{
	if (svs == NULL)
		return;

	free(svs->svname);
	free(svs->jailname);
	free(svs->pidfile);
	free(svs);

	return;
}

/*
 * Print usage information.
 */
static void
usage(void)
{
	fprintf(stderr, "usage: fscd\n"
					"options:\n"
					"	-V   Show version info.\n"
					"	-d   Daemonize.\n"
					"	-v   Verbosity, use multiple times.\n"
					"	-p P Use pidfile P.\n"
					"	-s S Use socket S.\n"
					"	-c C Use config file C.\n");
	exit(EX_USAGE);
}

/*
 * Print version information.
 */
static void
version(void)
{
	fprintf(stderr, "fscd version %s\n", VERSION);
	fprintf(stderr, "fscd protocol version: %d\n", SVS_PROTO_VER);
	exit(EX_USAGE);
}

/*
 * Print an error message either to stdout or to syslog, depending on debug
 * being set.
 */
static void
printlog(int priority, const char *logstr, ...)
{
	va_list tmplist;

	va_start(tmplist, logstr);

	vsyslog(priority, logstr, tmplist);

	va_end(tmplist);
	return;
}

/*
 * Check whether a service, based on its structure is running. We use
 * a mix of checking a pidfile and service(8) output
 * for that. It knows best about the running specifics of the service.
 */
static int
service_running(struct service *svs)
{
	char *cmdstr;
	int retcode;
	struct stat pidstat;

	if (svs->pidfile != NULL) {
		if (stat(svs->pidfile, &pidstat) == -1) {
			printlog(LOG_ERR, "The provided pidfile does not "
			"exist. The service is not running.");
			return -1;
		}

		if (!S_ISREG(pidstat.st_mode)) {
			printlog(LOG_ERR, "The provided pidfile is not "
			"a regular file.");
			return -1;
		}
	}

	if (svs->jailname != NULL) {
		if (asprintf(&cmdstr, SERVICE " -j %s %s status",
			    svs->jailname, svs->svname) == -1) {
			printlog(LOG_ERR, "Could not construct status "
			    "command for %s in jail %s.",
			    svs->jailname, svs->svname);
			return -1;
		}
	} else {
		if (asprintf(&cmdstr, SERVICE " %s " STATUS,
		    svs->svname) == -1) {
			printlog(LOG_ERR, "Could not construct status "
			    "command for %s.", svs->svname);
			return -1;
		}
	}

	retcode = system(cmdstr);
	free(cmdstr);

	if (retcode == -1 || !WIFEXITED(retcode) ||
		WEXITSTATUS(retcode) != 0)
			return -1;

	return 0;
}

/*
 * XXX: Superseded by new get_* functions.
 *
 * Check if a service is in a jail or is registered alone. Unique services
 * are either by name+jail or just name. If we find one, tell the caller.
 */
static int
service_registered(struct fscd_cfg *config, uint64_t mysvsid)
{
	struct service *svs;

	svs = get_service_by_id(config, mysvsid);

	if (svs == NULL)
		return -1;

	return 0;
}

/*
 * Create a struct service * from the given name.
 * The structure should be considered safe to access
 * afterward and the caller can add or modify data as
 * needed. If it comes back as NULL, something bad
 * probably happened.
 */
static struct service *
make_service(const char *sname)
{
	struct service *svs;
	char errorstr[LINE_MAX];

	svs = calloc(1, sizeof(*svs));
	if (!svs) {
		if (strerror_r(errno, errorstr, sizeof errorstr))
			printlog(LOG_ERR, "malloc for %s failed.", sname);
		else
			printlog(LOG_ERR, "malloc for %s failed: %s",
			    sname, errorstr);
		return NULL;
	}

	if (asprintf(&svs->svname, "%s", sname) <= 0) {
		if (strerror_r(errno, errorstr, sizeof errorstr))
			printlog(LOG_ERR, "asprintf for %s failed.", sname);
		else
			printlog(LOG_ERR, "asprintf for %s failed: %s",
			    sname, errorstr);
		free(svs);
		return NULL;
	}

	return svs;
}

/*
 * Start a service, try filling out the new process data.
 */
static int
start_service(struct service *svs)
{
	char errorstr[LINE_MAX], pinput[LINE_MAX];
	int wcnt, ret, retcode;
	char *cmdstr;
	struct procdata myprocs;
	FILE *pp;

	/* Work within the constraints of the jail. */
	if (svs->jailname != NULL) {
		if (asprintf(&cmdstr, JEXEC " %s " SERVICE " %s " START,
		    svs->jailname, svs->svname) <= 0) {
			if (strerror_r(errno, errorstr, sizeof(errorstr)))
				printlog(LOG_ERR, "asprintf for executing "
				    "%s in jail %s failed: %s", svs->svname,
				    svs->jailname, errorstr);
			else
				printlog(LOG_ERR, "asprintf for executing "
				    "%s in jail %s failed.", svs->svname,
				    svs->jailname);
		}
	} else if (asprintf(&cmdstr, SERVICE " %s " START, svs->svname) <= 0) {
		if (strerror_r(errno, errorstr, sizeof(errorstr)))
			printlog(LOG_ERR, "asprintf for executing %s "
			    "failed: %s", svs->svname, errorstr);
		else
			printlog(LOG_ERR, "asprintf for executing %s "
			    "failed.", svs->svname);
		return -1;
	}

	pp = popen(cmdstr, "r");
	free(cmdstr);
	if (pp == NULL) {
		if (strerror_r(errno, errorstr, sizeof(errorstr)))
			printlog(LOG_ERR, "popen failed: %s", svs->svname,
			    errorstr);
		else
			printlog(LOG_ERR, "popen failed.", svs->svname);
		return -1;
	}

	while (fgets(pinput, sizeof pinput, pp) != NULL) {
		if (strstr(pinput, "_enable to YES in") != NULL) {
			pclose(pp);
			return 1;
		}
	}

	retcode = pclose(pp);
	if (retcode == -1 || !WIFEXITED(retcode) ||
	    WEXITSTATUS(retcode) != 0)
		return -1;

	/* Refresh our stored pid and re-register with kqueue. */
	ret = -1;
	myprocs.pid = -1;
	for (wcnt = 10; wcnt >= 0; wcnt--) {
		myprocs = fill_svs_procinfo(svs);
		if (myprocs.pid > 0) {
			ret = 0;
			break;
		} else {
			sleep(1);
		}
	}
	svs->my_procdata = myprocs;
	return ret;
}

/*
 * Register a service to kqueue.
 */
static int
kqueue_service(struct fscd_cfg *config, struct service *svs)
{
	struct kevent kq_events;
	char errorstr[LINE_MAX];

	memset(&kq_events, 0, sizeof(struct kevent));
	EV_SET(&kq_events, svs->my_procdata.pid, EVFILT_PROC, EV_ADD |
		    EV_ENABLE | EV_ONESHOT, NOTE_EXIT, 0, 0);

	if (kevent(config->kq, &kq_events, 1, NULL, 0, NULL) == -1) {
		if (strerror_r(errno, errorstr, sizeof errorstr))
			printlog(LOG_ERR, "Registering kq event "
			    "failed");
		else
			printlog(LOG_ERR, "Registering kq event "
			    "failed: %s", errorstr);
		return -1;
	}
	return 0;
}

/*
 * Register a new running service, filling out process information.
 * This function is only intended for new services, the ID should be
 * consistent during the service "lifetime." Other functions that
 * manage restarts and resumes should call the kqueue registration
 * themselves.
 */
static int
register_service(struct fscd_cfg *config, struct service *svs)
{
	if (kqueue_service(config, svs)) {
		printlog(LOG_ERR, "Unable to register %s with kqueue",
		    svs->svname);
		return -1;
	}

	SLIST_INSERT_HEAD(&config->service_list, svs, next);
	printlog(LOG_INFO, "%s has been added.", svs->svname);

	return 0;
}

/*
 * Remove a service from the monitoring list and free it.
 * Match both the name and jailname just to be sure.
 * Check and remove any retry entry, if one exists.
 * Return 0 on success, 1 if nothing was found.
 *
 * This function should be called with the lock held.
 */
static int
unregister_service(struct fscd_cfg *config, uint64_t mysvsid)
{
	struct service *svs;

	int ret = -1;

	SLIST_FOREACH(svs, &config->service_list, next) {
		if (svs->svs_id != mysvsid)
			continue;

		/*
		 * It is only our responsibility to remove an item from
		 * the main list for whatever reason. If the caller
		 * needs retry entries or the service to be gone, it
		 * should do that.
		 */
		SLIST_REMOVE(&config->service_list, svs, service, next);

		/* We do not free the service, it should be freed elsewhere */
		printlog(LOG_INFO, "%s has been removed.", svs->svname);
		ret = 0;
		break;
	}

	return ret;
}

/*
 * Open the configuration. Read services from that file and start and
 * monitor them if they are not running.
 *
 * XXX: Old format, needs updated. I'm thinking a name=value setup.
 *
 * Do not call while holding a lock. The appropriate locking is performed
 * here as services will be read and added to the monitoring queue.
 *
 */
static int
readconf(struct fscd_cfg *config)
{
	int ret;
	char finput[LINE_MAX];
	char errorstr[LINE_MAX];
	FILE *fd;
	struct service *svs;
	unsigned int nlindex;

	ret = 0;

	fd = fopen(conffile, "r");
	if (fd == NULL) {
		if (strerror_r(errno, errorstr, sizeof errorstr))
			printlog(LOG_ERR, "Opening configuration failed");
		else
			printlog(LOG_ERR, "Opening configuration failed: %s",
			    errorstr);
		return -1;
	}

	svs = calloc(1, sizeof(*svs));
	pthread_mutex_lock(&config->service_mtx);
	while ((fgets(finput, sizeof finput, fd)) != NULL) {
		nlindex = strcspn(finput, "\n");
		if (nlindex < sizeof finput)
			finput[nlindex] = 0;
		if (finput[0] == '#')
			continue;
		svs->svname = strdup(finput);
		if (service_running(svs)) {
			if (service_registered(config, svs->svs_id)) {
				continue;
			} else {
				/* Service already running. Just register. */
				svs = make_service(finput);
				if (!svs) {
					printlog(LOG_ERR, "%s could not be "
					    "built a structure for.", finput);
					ret = -1;
				} else if ((ret = register_service(config, svs))) {
					if (ret < 0)
						printlog(LOG_ERR, "%s could "
						    "not be monitored.",
						    svs->svname);
					else
						printlog(LOG_ERR, "%s could "
						    "not be monitored. Set "
						    "%s_enable to YES in "
						    "%cetc/rc.conf.",
						    svs->svname, svs->svname,
						    '/');
					free_service(svs);
				} else {
					printlog(LOG_INFO, "%s is being monitored.",
					    svs->svname);
				}
			}
		} else {
			if (service_registered(config, svs->svs_id)) {
				/*
				 * Service already registered. We should never
				 * get to this point!
				 */
				printlog(LOG_ERR, "%s is registered, but not "
				    "running.", finput);
				ret = -1;
			} else {
				/* Service not running. Try to start and register. */
				svs = make_service(finput);
				if (!svs) {
					printlog(LOG_ERR, "%s could not be "
					    "built a structure for.", finput);
					ret = -1;
				} else if ((ret = start_service(svs))) {
					if (ret < 0)
						printlog(LOG_ERR, "%s could "
						    "not be started.", svs->svname);
					else
						printlog(LOG_ERR, "%s could "
						    "not be started. Set "
						    "%s_enable to YES in "
						    "%cetc/rc.conf.",
						    svs->svname, svs->svname,
						    '/');
					free_service(svs);
				} else if ((ret = register_service(config, svs))) {
					if (ret < 0)
						printlog(LOG_ERR, "%s could "
						    "not be monitored.",
						    svs->svname);
					else
						printlog(LOG_ERR, "%s could "
						    "not be monitored. Set "
						    "%s_enable to YES in "
						    "%cetc/rc.conf.",
						    svs->svname, svs->svname,
						    '/');
					free_service(svs);
				} else if ((ret = handle_waiting(config,
				    svs->svs_id))) {
					printlog(LOG_ERR, "%s failed to wait "
					    "for %s to start. It is "
					    "recommended that the service be "
					    "removed and re-added.",
					    svs->svname);
				} else {
					printlog(LOG_INFO, "%s started from "
					    "config file.", svs->svname);
				}
			}
		}
	}
	pthread_mutex_unlock(&config->service_mtx);
	fclose(fd);
	return ret;
}

/*
 * The client sends us a packet for each service, which contains
 * a packet header, a TLV (or multiple TLVs) to manage a service.
 * See pkt_switcher() for more information on the format.
 */
static void *
connect_monitor(void *var)
{
	int s, s2, len;
	socklen_t cnt;
	struct sockaddr_un local, remote;
	char errorstr[LINE_MAX], *recbuf, *reply;
	struct iovec iov;
	struct msghdr msg;
	struct svs_response response;
	size_t reply_len;
	ssize_t rec_bytes;

	printlog(LOG_INFO, "Server thread started.");

	struct fscd_cfg *config = var;
	memset(&response, 0, sizeof(response));
	memset(&local, 0, sizeof(local));
	memset(&remote, 0, sizeof(remote));

	/* Some safe values for now. */
	reply_len = 0;
	response.version = SVS_PROTO_VER;
	response.status = SVS_STATUS_INTERNAL_ERROR;
	response.length = 0;

	if ((s = socket(PF_LOCAL, SOCK_SEQPACKET, 0)) == -1) {
		if (strerror_r(errno, errorstr, sizeof errorstr))
			printlog(LOG_ERR, "Creating socket failed.");
		else
			printlog(LOG_ERR, "Creating socket failed: %s",
			    errorstr);
		exit(1);
	}

	local.sun_family = PF_LOCAL;
	if (strlcpy(local.sun_path, socketname, sizeof(local.sun_path)) >=
	    sizeof(local.sun_path)) {
		printlog(LOG_ERR, "Socket path too long.");
		exit(1);
	}

	if (unlink(local.sun_path) == -1)
		if (errno != ENOENT) {
			if (strerror_r(errno, errorstr, sizeof errorstr))
				printlog(LOG_ERR, "Deleting socket failed.");
			else
				printlog(LOG_ERR, "Deleting socket failed: %s",
				    errorstr);
			exit(1);
		}

	len = strlen(local.sun_path) + sizeof(local.sun_family) + 1;
	if (bind(s, (struct sockaddr *)&local, len) == -1) {
		if (strerror_r(errno, errorstr, sizeof errorstr))
				printlog(LOG_ERR, "Binding to socket failed.");
		else
			printlog(LOG_ERR, "Binding to socket failed: %s",
			    errorstr);
		exit(1);
	}

	if (chmod(socketname, S_IRWXU) == -1) {
		if (strerror_r(errno, errorstr, sizeof errorstr))
			printlog(LOG_ERR, "Changing socket permissions "
			    "failed.");
		else
			printlog(LOG_ERR, "Changing socket permissions "
			    "failed: %s", errorstr);
		exit(1);
	}

	if (listen(s, 5) == -1) {
		if (strerror_r(errno, errorstr, sizeof errorstr))
			printlog(LOG_ERR, "Listening to socket failed.");
		else
			printlog(LOG_ERR, "Listening to socket failed: %s",
			    errorstr);
		exit(1);
	}

	for (;;) {
		cnt = sizeof(remote);
		/* Attempt to gracefully handle accept() failure. */
		for (int retries = 5; retries >= 0; retries--) {
			s2 = accept(s, (struct sockaddr *)&remote, &cnt);
			if (s2 >= 0) {
				break;
			} else if (errno == EINTR || errno == ECONNABORTED) {
				if (retries == 0) {
					if (strerror_r(errno, errorstr,
					    sizeof errorstr))
						printlog(LOG_ERR, "accept "
						    "retries exhausted.");
					else
						printlog(LOG_ERR, "accept "
						    "retries exhausted: %s",
						    errorstr);
					exit(1);
				} else {
					sleep(1);
					continue;
				}
			} else {
				exit(1);
			}
		}

		/* If we fail to allocate a buffer, that's an error. */
		recbuf = malloc(SVS_MAX_MSG);
		if (recbuf == NULL) {
			printlog(LOG_ERR, "Unable to allocate memory for "
			    "receiving a client message.");
			close(s2);
			continue;
		}

		memset(&msg, 0, sizeof(msg));
		iov.iov_base = recbuf;
		iov.iov_len = SVS_MAX_MSG;
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;

		rec_bytes = recvmsg(s2, &msg, 0);
		if (rec_bytes == -1) {
			printf("Client sent -1 instead of a packet");
			close(s2);
			free(recbuf);
			continue;
		}

		if (msg.msg_flags & MSG_TRUNC) {
			printf("Response exceeds maximum size.");
			close(s2);
			free(recbuf);
			continue;
		}

		if (rec_bytes == 0) {
			printf("Server received and empty packet.\n");
			close(s2);
			free(recbuf);
			continue;
		}

		if ((size_t)rec_bytes < sizeof(struct svs_header)) {
			printf("Incomplete response header.\n");
			close(s2);
			free(recbuf);
			continue;
		}

		/* Before moving forward, reset the response for this request. */
		memset(&response, 0, sizeof(response));
		response.version = SVS_PROTO_VER;
		response.status = SVS_STATUS_INTERNAL_ERROR;
		response.length = 0;

		/*
		 * Packet has arrived and passed checks. Send it to be
		 * processed. We will receive a reply.
		 */
		reply = pkt_switcher(config, recbuf, (ssize_t)rec_bytes,
		    &reply_len);

#ifdef DEBUG
		printf("CONNECTOR: reply = %p, reply_len = %zu\n",
		    (void *)reply, reply_len);
		fflush(stdout);
#endif
		if (reply == NULL) {
			printlog(LOG_ERR, "The responder returned an empty "
			    "message. Nothing will be sent to the client.");
			free(recbuf);
			close(s2);
			continue;
		}

		/* Let us send this message back to the client. */
		memset(&msg, 0, sizeof(msg));
		iov.iov_base = reply;
		iov.iov_len = reply_len;
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;

#ifdef DEBUG
		printf("CONNECTOR: Sending %zu bytes\n", reply_len);
		printf("CONNECTOR: Response header size: %zu\n",
		    sizeof(struct svs_response));
		struct svs_response *test = (struct svs_response *)reply;
		printf("CONNECTOR: Version: %u\n", test->version);
		printf("CONNECTOR: Status: %u\n", test->status);
		printf("CONNECTOR: Header length: %u\n", test->length);
		printf("CONNECTOR: Response text:\n%s\n",
		    reply + sizeof(struct svs_response));
		fflush(stdout);
#endif
		rec_bytes = sendmsg(s2, &msg, 0);
#ifdef DEBUG
		printf("CONNECTOR: sendmsg returned %zd\n", rec_bytes);
#endif
		if (rec_bytes == -1 || (size_t)rec_bytes != reply_len) {
			printlog(LOG_INFO, "Received no reply from the client "
			    "when sending a status.");
			free(recbuf);
			close(s2);
			continue;
		}

		free(reply);
		free(recbuf);
		close(s2);

		/* Should we cleanup after this packet? */
		if (atomic_load(&fshutdown))
			fscd_shutdown(EXIT_SUCCESS);
	}
}

/*
 * XXX: There is  a liberal use of strdup() for messages but little
 * checking of their success. In the future, a wrapper with a check
 * would be nice. Add that to the list.
 *
 * Format any messages that need returned to the client. Then return
 * that message buffer back to the caller.
 */
static char *
responder(uint32_t *status, const char *payload,
    size_t payload_len, size_t *reply_len)
{
	size_t total_size, prefix_len;
	struct svs_response resp_svs;
	char *buffer;
	const char *prefix;

	/* Be safe here. I would like to send a real message though. */
	if (reply_len == NULL || status == NULL)
		return NULL;

	*reply_len = 0;
	if (payload == NULL && payload_len != 0)
		return NULL;

	/* Protect from padding issues. */
	memset(&resp_svs, 0, sizeof(resp_svs));

	switch (*status) {
		case SVS_STATUS_SUCCESS:
			prefix = "The operation completed successfully:\n";
			break;
		case SVS_STATUS_FAILURE:
			prefix = "The operation failed:\n";
			break;
		case SVS_STATUS_INVALID_VERSION:
			prefix = "Message received from an invalid protocol "
			    "version:\n";
			break;
		case SVS_STATUS_INVALID_PACKET:
			prefix = "Invalid packet received.\n";
			break;
		case SVS_STATUS_INVALID_TLV:
			prefix = "Invalid TLV came across the socket:\n";
			break;
		case SVS_STATUS_UNKNOWN_COMMAND:
			prefix = "The service name was invalid:\n";
			break;
		case SVS_STATUS_UNKNOWN_TLV:
			prefix = "Invalid TLV found in packet.\n";
			break;
		case SVS_STATUS_SERVICE_NOT_FOUND:
			prefix = "Requested service does not have a startup "
			    "script.\n";
			break;
		case SVS_STATUS_SERVICE_EXISTS:
			prefix = "That service is already registered.\n";
			break;
		case SVS_STATUS_INTERNAL_ERROR:
			prefix = "Unknown error:\n";
			break;
		default:
			prefix = "Unknown Error Status:\n";
			break;
	}

	prefix_len = strlen(prefix);

	/* The responder needs a better way to tell us about these? */
	if (prefix_len > SVS_MAX_MSG - sizeof(resp_svs))
		return NULL;

	/* XXX: Should send some kind of reply. */
	if (payload_len >=  SVS_MAX_MSG - sizeof(resp_svs))
		return NULL;

	/* New total size. */
	total_size = sizeof(resp_svs) + prefix_len + payload_len + 1;

#ifdef DEBUG
	printf("RESPONDER: payload_len = %zu\n", payload_len);
	printf("RESPONDER: total_size = %zu\n", total_size);
#endif
	resp_svs.version = SVS_PROTO_VER;
	resp_svs.status = *status;
	resp_svs.length = prefix_len + payload_len + 1;

	buffer = malloc(total_size);
	if (buffer == NULL)
		/* Error here */
		return NULL;

	memcpy(buffer, &resp_svs, sizeof(resp_svs));
	memcpy(buffer + sizeof(resp_svs), prefix, prefix_len);

	if (payload_len != 0)
		memcpy(buffer + sizeof(resp_svs) + prefix_len, payload,
		    payload_len);

	/*
	 * The "agreement" between both sides is that each packet ends
	 * with NUL so we may access them safely.
	 */
	buffer[sizeof(resp_svs) + prefix_len + payload_len] = '\0';
	*reply_len = total_size;

#ifdef DEBUG
	printf("RESPONDER: assigned reply_len = %zu\n", *reply_len);
	fflush(stdout);
#endif
	return buffer;
}

/*
 * Communication has been broken into separate functions. They
 * are separated from the accept reader inside of connect_monitor()
 * above. This is the packet switcher function and it does two things:
 *
 * 1: Take a packet, read the header, route accordingly.
 * 2: Get the return message from the task manager.
 * 3: Send that message back to be formatted and returned to the client.
 *
 * The end result should be a reply and the following variables:
 * The reply variable is the total reply.
 * The payload variable is the payload after our packet headers.
 * The reply_len variable is the total length of the packet+payload.
 * The payload_len variable is the total length of the payload only.
 *
 * NOTE: The invariant here is that the client adds '\0' to every sent
 * string value. And that is always a text value, right after the header,
 * size of the total_length - header_size. See fsc_pprotocol(7) for
 * a more in-depth explanation on the implementation.
 */
static char *
pkt_switcher(struct fscd_cfg *config, const char *packet, size_t len,
    size_t *reply_len)
{
	char *reply, *buffer;
	size_t offset, pkt_end, payload_len;
	uint32_t status;
	struct svs_header new_svs;

	/*
	 * Set a default error code to be failure, if things work out
	 * for the best, a successful message will be returned.
	 */
	status = SVS_STATUS_INTERNAL_ERROR;
	offset = pkt_end = 0;
	reply = NULL;

	/*
	 * Be careful about reuse ... Still want a more generic error ...
	 * Anyway, we set it here to be safe but the responder manages
	 * the actual reply length, we only care about safety.
	 */
	if (reply_len == NULL)
		return NULL;
	*reply_len = 0;

	/* It is an issue if the length is fewer bytes than the header. */
	if (len < sizeof(struct svs_header))
		return NULL;

	/* Prevent *possible* alignment and strict-aliasing issues. */
	memcpy(&new_svs, packet + offset, sizeof(new_svs));

	/* Quick bounds check */
	if (new_svs.length > len - sizeof(struct svs_header)) {
		printlog(LOG_ERR, "Malformed packet received "
		    "from the client. It will not be processed.");
		return NULL;
	}

	/* Safe to use, check the version. */
	if (new_svs.version != SVS_PROTO_VER) {
		printlog(LOG_ERR, "Received packet from a different "
		    "protocol version, stopping.");
		return NULL;
	}

	/*
	 * Protect against malformed packets. The header length
	 * is the authority here.
	 */
	if (new_svs.length != len - sizeof(struct svs_header)) {
		printlog(LOG_ERR, "Malformed packet received.");
		return NULL;
	}

	/*
	 * Each initial packet should come with a header and that
	 * header will determine where any tlvs in the packet should
	 * be sent for processing.
	 */
	pkt_end = sizeof(struct svs_header) + new_svs.length;
	offset = sizeof(struct svs_header);

	/* And here is a switch for your switch. */
	switch(new_svs.action) {
		case VENABLE:
			reply = do_enable(config, packet, offset,
			    pkt_end, &status);
			break;
		case VDISABLE:
			reply = do_disable(config, packet, offset,
			    pkt_end, &status);
			break;
		case VRESUME:
			reply = do_resume(config, packet, offset,
			    pkt_end, &status);
			break;
		case VSTATUS:
			reply = provide_status(config, &status);
			break;
		case VSHUTDOWN:
			atomic_store(&fshutdown, 1);
			reply = do_shutdown(config, &status);
			break;
		default:
			status = SVS_STATUS_UNKNOWN_COMMAND;
			break;
	}

	if (reply != NULL)
		payload_len = strlen(reply);
	else
		payload_len = 0;

	buffer = responder(&status, reply, payload_len, reply_len);
#ifdef DEBUG
	printf("SWITCHER: responder returned %p, reply_len = %zu\n",
	    (void *)buffer, *reply_len);
	fflush(stdout);
#endif
	free(reply);
	return buffer;
}

/*
 * Enable will add the service to monitoring. There are several
 * checks that need to pass such as having a valid name field,
 * that the service exists, and is either running or may be
 * started.
 *
 * Jail existence is not checked here, the client will not
 * send a request to manage a jailed service without an
 * actual jid being known to the kernel.
 */
static char *
do_enable(struct fscd_cfg *config, const char *packet, size_t offset,
    size_t pkt_end, uint32_t *status)
{
	char *name, *jailname, *pidfile, *retry_cnt, *retry_int, *reply;
	const char *val;
	struct svs_tlv new_tlv;
	struct procdata svspids;
	struct service *tmpsvs, *svs;

	name = jailname = pidfile = retry_cnt = retry_int =
	    reply = NULL;

	/* Header was interpreted previously, now run through the tlvs. */
	while (offset < pkt_end) {
		if (sizeof(new_tlv) > pkt_end - offset) {
			reply = strdup("Incomplete TLV header.\n");
			*status = SVS_STATUS_INVALID_TLV;
			goto cleanup;
		}

		/* Prevent issues here (alignment, strict-aliasing. */
		memcpy(&new_tlv, packet + offset, sizeof(new_tlv));
		offset += sizeof(new_tlv);

		if (new_tlv.length > pkt_end - offset) {
			reply = strdup("Incomplete TLV value.\n");
			*status = SVS_STATUS_INVALID_TLV;
			goto cleanup;
		}

		if (new_tlv.length == 0) {
			reply = strdup("Empty TLV value.\n");
			*status = SVS_STATUS_INVALID_TLV;
			goto cleanup;
		}

		/*
		 * Get the attached variable location and then advance our
		 * offset past the total tlv.
		 */
		val = packet + offset;
		offset += new_tlv.length;

		switch (new_tlv.type) {
			case SVS_NAME:
				name = strndup(val, new_tlv.length);
				if (name == NULL) {
					reply = strdup("Name could not "
					    "be copied.\n");
					*status =
					    SVS_STATUS_INTERNAL_ERROR;
					goto cleanup;
				}
				break;
			case SVS_PIDFILE:
				pidfile = strndup(val, new_tlv.length);
                                if (pidfile == NULL) {
                                        reply = strdup("The pidfile could not "
					    "be copied.\n");
                                        *status =
					    SVS_STATUS_INTERNAL_ERROR;
                                        goto cleanup;
                                }
				break;
			case SVS_JAIL:
				jailname = strndup(val, new_tlv.length);
                                if (jailname == NULL) {
                                        reply = strdup("Jailname could not "
					    "be copied.\n");
                                        *status =
					    SVS_STATUS_INTERNAL_ERROR;
                                        goto cleanup;
                                }
				break;
			case SVS_RETRYINT:
				retry_int = strndup(val, new_tlv.length);
				if (retry_int == NULL) {
					reply = strdup("Retry interval is "
					    "empty? Something is wrong.\n");
					*status =
					    SVS_STATUS_INTERNAL_ERROR;
					goto cleanup;
				}
				break;
			case SVS_RETRYCNT:
				retry_cnt = strndup(val, new_tlv.length);
				if (retry_cnt == NULL) {
					reply = strdup("Retry count is "
					    "empty? Something is wrong.\n");
					*status =
					    SVS_STATUS_INTERNAL_ERROR;
					goto cleanup;
				}
				break;
			default:
				reply = strdup("Unknown TLV type.\n");
				*status = SVS_STATUS_INVALID_TLV;
				goto cleanup;
				break;
		}
	}

	if (val[new_tlv.length -1] != '\0') {
		reply = strdup("TLV value is not NUL terminated.\n");
		*status = SVS_STATUS_INVALID_TLV;
		goto cleanup;
	}

	/* At minimum, we need a valid name. Perform checks. */
	if (name == NULL) {
		reply = strdup("Service name cannot be empty but here "
		    "we are.\n");
		*status = SVS_STATUS_UNKNOWN_COMMAND;
		goto cleanup;
	}

	/*
	 * Make service returns a (hopefully) trustworthy pointer to
	 * a service structure populated with the name. The job here
	 * is to put a service together and register it.
	 */
	if (valid_noun(name) == -1) {
		reply = strdup("Invalid service name extracted.\n");
		*status = SVS_STATUS_UNKNOWN_COMMAND;
		goto cleanup;
	}

	svs = make_service(name);
	if (svs == NULL) {
		reply = strdup("Could not build service structure.\n");
		*status = SVS_STATUS_INTERNAL_ERROR;
		goto cleanup;
	}

	/*
	 * Is jailname not being real a not found, invalid jail, or ?
	 */
	if (jailname != NULL) {
		if (valid_noun(jailname) == 0) {
			/* Done in fscadm, but it may have gone away. */
			if (jail_getid(jailname) > 0)
				svs->jailname = strdup(jailname);
		} else {
			reply = strdup("Invalid jail name extracted.\n");
			*status = SVS_STATUS_SERVICE_NOT_FOUND;
			goto cleanup;
		}
	}

	/* The file will get a stat() test later. */
	if (pidfile != NULL) {
		svs->pidfile = strdup(pidfile);
	}

	/* If the service is running, fill process info. */
	if (service_running(svs) == -1) {
		if (start_service(svs) != 0) {
			reply = strdup("Could not start service.\n");
			free_service(svs);
			*status = SVS_STATUS_INTERNAL_ERROR;
			goto cleanup;
		}
	}

	/*
	 * We do not need to hold the lock while getting PIDs and
	 * doing service things. We will need to reacquire the lock
	 * when doing the list stuff though.
	 */
	svspids = fill_svs_procinfo(svs);
	if (svspids.pid <= 0) {
		/* We could not get PID data. */
		reply = strdup("Could not get process information.\n");
		*status = SVS_STATUS_INTERNAL_ERROR;
		free_service(svs);
		goto cleanup;
	}

	svs->my_procdata = svspids;
	svs->restarting = 0;
	svs->retry_int = get_int(retry_int);
	svs->retry_cnt = get_int(retry_cnt);

	/*
	 * Do another check before we register, just to be sure nothing
	 * changed.
	 */
	pthread_mutex_lock(&config->service_mtx);
	if (jailname != NULL)
		tmpsvs = get_service_by_jail(config, svs->svname, svs->jailname);
	else
		tmpsvs = get_service_by_name(config, svs->svname);

	if (tmpsvs != NULL) {
		reply = strdup("This service is already registered.\n");
		free_service(svs);
		*status = SVS_STATUS_INTERNAL_ERROR;
		pthread_mutex_unlock(&config->service_mtx);
		goto cleanup;
	}

	/* XXX: I think kqueue registration should move out of register. */
	/* We are here, add the ID and perform the registration. */
	svs->svs_id = ++config->next_svs_id;
	if (register_service(config, svs)) {
		reply = strdup("Could not monitor service.\n");
		free_service(svs);
		*status = SVS_STATUS_INTERNAL_ERROR;
		pthread_mutex_unlock(&config->service_mtx);
		goto cleanup;
	}

	/* Unlock, inform the user. */
	pthread_mutex_unlock(&config->service_mtx);
	reply = strdup("Service added successfully.\n");
	*status = SVS_STATUS_SUCCESS;

	/* This is safe, these are all duplicated into service fields. */
	cleanup:
		free(name);
		free(jailname);
		free(pidfile);
		free(retry_cnt);
		free(retry_int);

	return reply;
}

/*
 * Resume monitoring this service. We receive a packet requesting
 * a stopped service to be monitored again. This happens when a service
 * failed to restart and exhausted all retries. This exposes a small
 * issue to fix in the future: Disable removes, not stops. Add a remove
 * and let disable just stop.
 */
static char *
do_resume(struct fscd_cfg *config, const char *packet, size_t offset,
    size_t pkt_end, uint32_t *status)
{
	char *name, *jailname, *reply;
	const char *val;
	struct svs_tlv new_tlv;
	struct service *tmpsvs;
	struct procdata svspids;

	name = jailname = reply = NULL;
	svspids.pid = -1;

	/* Header was interpreted before, now run through the tlvs. */
	while (offset < pkt_end) {
		if (sizeof(new_tlv) > pkt_end - offset) {
			reply = strdup("Incomplete TLV header.\n");
			*status = SVS_STATUS_INVALID_TLV;
			goto cleanup;
		}

		/* Prevent issues here (alignment, strict-aliasing. */
		memcpy(&new_tlv, packet + offset, sizeof(new_tlv));
		offset += sizeof(new_tlv);

		if (new_tlv.length > pkt_end - offset) {
			reply = strdup("Incomplete TLV value.\n");
			*status = SVS_STATUS_INVALID_TLV;
			goto cleanup;
		}

		if (new_tlv.length == 0) {
			reply = strdup("Empty TLV value.\n");
			*status = SVS_STATUS_INVALID_TLV;
			goto cleanup;
		}

		/* Assign var then advance our offset past the tlv value. */
		val = packet + offset;
		offset += new_tlv.length;

		switch (new_tlv.type) {
			case SVS_NAME:
				name = strndup(val, new_tlv.length);
				if (name == NULL) {
					reply = strdup("Name could not be "
					    "copied.\n");
					*status = SVS_STATUS_INTERNAL_ERROR;
					goto cleanup;
				}
				break;
			case SVS_JAIL:
				jailname = strndup(val, new_tlv.length);
				if (jailname == NULL) {
					reply = strdup("Jailname could not be "
					    "copied.\n");
					*status = SVS_STATUS_INTERNAL_ERROR;
					goto cleanup;
				}
				break;
			default:
				reply = strdup("Unknown TLV type.\n");
				*status = SVS_STATUS_INVALID_TLV;
				goto cleanup;
		}
	}

	if (val[new_tlv.length -1] != '\0') {
		reply = strdup("TLV value is not NUL terminated.\n");
		*status = SVS_STATUS_INVALID_TLV;
		goto cleanup;
	}

	/* At minimum, we need a valid name. Perform checks. */
	if (name == NULL) {
		reply = strdup("Service name cannot be empty "
		    "but here we are.\n");
		*status = SVS_STATUS_UNKNOWN_COMMAND;
		goto cleanup;
	}

	/*
	 * XXX: Positive and negative here. Services are registered with
	 * EV_ONESHOT so they are removed after the event fires. No need
	 * to deal with that cleanup and adding a service back to monitoring
	 * is easy. The downside is offloading registration state authority
	 * to the kernel. Consider adding a kq_registered field to the
	 * service structure in the near future.
	 */

	/* Safety first! */
	if (valid_noun(name) == -1) {
		reply = strdup("Invalid service name extracted.\n");
		*status = SVS_STATUS_UNKNOWN_COMMAND;
		goto cleanup;
	}

	if (jailname != NULL) {
		if (valid_noun(jailname) == -1) {
			reply = strdup("Invalid jail name extracted.\n");
			*status = SVS_STATUS_UNKNOWN_COMMAND;
			goto cleanup;
		}
	}

	/* Grab the lock here so we can safe search and return. */
	pthread_mutex_lock(&config->service_mtx);
	if (jailname != NULL)
		tmpsvs = get_service_by_jail(config, name, jailname);
	else
		tmpsvs = get_service_by_name(config, name);

	if (tmpsvs == NULL) {
		/* We did not identify an existing service. */
		reply = strdup("Unable to identify an existing service.\n");
		*status = SVS_STATUS_SERVICE_NOT_FOUND;
		pthread_mutex_unlock(&config->service_mtx);
		goto cleanup;
	}

	/* Make sure we are not in a restarting state. */
	if (tmpsvs->restarting) {
		reply = strdup("Service is in a restarting state, "
		    "try again later.\n");
		*status = SVS_STATUS_SERVICE_EXISTS;
		pthread_mutex_unlock(&config->service_mtx);
		goto cleanup;
	}
	pthread_mutex_unlock(&config->service_mtx);

	/* Okay, so it exists and is not restarting, see if we can start it. */
	if (service_running(tmpsvs) == 0) {
		/* Sweet, just get the PID. */
	} else {
		/* Guess we have work to do. */
		if (start_service(tmpsvs) == -1) {
			reply = strdup("Could not start service to resume.\n");
			*status = SVS_STATUS_INTERNAL_ERROR;
			goto cleanup;
		}
	}

	/* The tmpsvs pointer may have gone stale, be safe. */
	pthread_mutex_lock(&config->service_mtx);
	if (jailname != NULL)
		tmpsvs = get_service_by_jail(config, name, jailname);
	else
		tmpsvs = get_service_by_name(config, name);
	pthread_mutex_unlock(&config->service_mtx);

	if (tmpsvs == NULL) {
		/* It flew away. */
		reply = strdup("Service went away when attempting "
		    "to resume.\n");
		*status = SVS_STATUS_UNKNOWN_COMMAND;
		goto cleanup;
	}

	/* Updating the kq is the job for every enable/resume caller. */
	if (kqueue_service(config, tmpsvs) == -1) {
		reply = strdup("Unable to register service with kqueue.\n");
		*status = SVS_STATUS_FAILURE;
		goto cleanup;
	}

	*status = SVS_STATUS_SUCCESS;
	reply = strdup("Service monitoring resumed successfully.\n");

	cleanup:
		free(name);
		free(jailname);

	return reply;
}

/*
 * Disable this service.
 *
 * This is the "old" shutdown that previously removed a service. A future
 * update, maybe the configuration file update, since it will force some
 * people to update scripts (or more?), disable should just stop monitoring
 * OR be faded out in favor of:
 * do_pause() (new disable, no removal)
 * do_remove() actually remove svs from monitoring
 * do_disable (deprecated state: friends, did the remove thing but will go
 * away in a future version).
 */
static char *
do_disable(struct fscd_cfg *config, const char *packet, size_t offset,
    size_t pkt_end, uint32_t *status)
{
	char *name, *jailname, *pidfile, *reply;
	const char *val;
	struct svs_tlv new_tlv;
	struct service *svs;
	pid_t mysvspid;

	name = jailname = pidfile = reply = NULL;

	/* Header was interpreted before, now run through the tlvs. */
	while (offset < pkt_end) {
		if (sizeof(new_tlv) > pkt_end - offset) {
			reply = strdup("Incomplete TLV header.\n");
			*status = SVS_STATUS_INVALID_TLV;
			goto cleanup;
		}

		/* Prevent issues here (alignment, strict-aliasing. */
		memcpy(&new_tlv, packet + offset, sizeof(new_tlv));
		offset += sizeof(new_tlv);

		if (new_tlv.length > pkt_end - offset) {
			reply = strdup("Incomplete TLV value.\n");
			*status = SVS_STATUS_INVALID_TLV;
			goto cleanup;
		}

		if (new_tlv.length == 0) {
			reply = strdup("Empty TLV value.\n");
			*status = SVS_STATUS_INVALID_TLV;
			goto cleanup;
		}

		/* Assign var then advance our offset past the tlv value. */
		val = packet + offset;
		offset += new_tlv.length;

		switch (new_tlv.type) {
			case SVS_NAME:
				name = strndup(val, new_tlv.length);
				if (name == NULL) {
					reply = strdup("Service name could "
					    "not be copied.\n");
					*status =
					    SVS_STATUS_INTERNAL_ERROR;
					goto cleanup;
				}
				break;
			case SVS_JAIL:
				jailname = strndup(val, new_tlv.length);
				if (jailname == NULL) {
					reply = strdup("Jailname could not "
					    "be copied.\n");
					*status =
					    SVS_STATUS_INTERNAL_ERROR;
					goto cleanup;
				}
				break;
			default:
				reply = strdup("Unknown TLV type.\n");
				*status = SVS_STATUS_INVALID_TLV;
				goto cleanup;
		}
	}

	if (val[new_tlv.length -1] != '\0') {
		reply = strdup("TLV value is not NUL terminated.\n");
		*status = SVS_STATUS_INVALID_TLV;
		goto cleanup;
	}

	/* At minimum, we need a valid name. Perform checks. */
	if (name == NULL) {
		reply = strdup("Service name cannot be empty but "
		    "here we are.\n");
		*status = SVS_STATUS_UNKNOWN_COMMAND;
		goto cleanup;
	}

	/* Safety first! */
	if (valid_noun(name) == -1) {
		reply = strdup("Invalid service name extracted.\n");
		*status = SVS_STATUS_UNKNOWN_COMMAND;
		goto cleanup;
	}

	if (jailname != NULL) {
		if (valid_noun(jailname) == -1) {
			reply = strdup("Invalid jail name extracted.\n");
			*status = SVS_STATUS_UNKNOWN_COMMAND;
			goto cleanup;
		}
	}

	/* Start with the jail, then try the name. */
	pthread_mutex_lock(&config->service_mtx);
	if (jailname != NULL)
		svs = get_service_by_jail(config, name, jailname);
	else
		svs = get_service_by_name(config, name);

	if (svs == NULL) {
		/* Hey, it can happen. We do not have it. */
		reply = strdup("Unable to find this service.\n");
		*status = SVS_STATUS_SERVICE_NOT_FOUND;
		pthread_mutex_unlock(&config->service_mtx);
		goto cleanup;
	}

	mysvspid = svs->my_procdata.pid;

	/* Remove any retry entries, if they exist. */
	if (svs->restarting)
		(void)remove_retry(config, svs->svs_id);

	/* Unregister the service. */
	if (unregister_service(config, svs->svs_id) == -1) {
		reply = strdup("Failed to remove service.\n");
		*status = SVS_STATUS_INTERNAL_ERROR;
		pthread_mutex_unlock(&config->service_mtx);
		goto cleanup;
	}

	/* Remove the kqueue ONESHOT event. */
	if (kq_unregister(config, mysvspid) == -1) {
		reply = strdup("Unable to remove kqueue event. The service "
		    "was still removed.\n");
		pthread_mutex_unlock(&config->service_mtx);
		/* This is non-fatal, just return early. */
		*status = SVS_STATUS_SUCCESS;
		goto cleanup;
	}

	/* Unlock and free the service. */
	pthread_mutex_unlock(&config->service_mtx);

	reply = strdup("Service removed successfully.\n");
	*status = SVS_STATUS_SUCCESS;
	free_service(svs);

	cleanup:
		free(name);
		free(jailname);

	return reply;
}

/*
 * Do the shutdown thing. Free all services and the retry
 * queue entries, etc. Try to be a clean and friendly neighbor.
 */
static char *
do_shutdown(struct fscd_cfg *config, uint32_t *status)
{
	/* We only need to free and send a message. */
	struct service *svs;
	struct retry_entry *retry;
	char *statusbuf;
	int error;

	/* Protection for manipulation while we sweep the floor. */
	pthread_mutex_lock(&config->service_mtx);

	config->shutdown = 1;
	error = pthread_cond_broadcast(&config->retry_cv);

	if (error != 0) {
		printlog(LOG_ERR, "Could not broadcast shutdown request. "
		    "Some threads may try to access missing resources.");
	}

	pthread_mutex_unlock(&config->service_mtx);
	pthread_join(config->retry_thr, NULL);
	pthread_join(config->service_thr, NULL);

	/* Clear all of our lists. */
	while (! SLIST_EMPTY(&config->service_list)) {
		svs = SLIST_FIRST(&config->service_list);
		SLIST_REMOVE_HEAD(&config->service_list, next);
		free_service(svs);
	}

	while (! SLIST_EMPTY(&config->retry_queue)) {
		retry = SLIST_FIRST(&config->retry_queue);
		SLIST_REMOVE_HEAD(&config->retry_queue, next);
		free(retry);
	}

	/*
	 * XXX: If we store thread count somewhere, in the future,
	 * we could pthread_join() here and wait for cleanup like
	 * a civilized person. We do not want to destroy resources
	 * when threads may still access them. Though, I wish the
	 * leaves in my yard would destroy themselves before I work
	 * on raking and chopping them for compost ...
	 */
	pthread_cond_destroy(&config->retry_cv);
	pthread_mutex_destroy(&config->service_mtx);

	if (config->kq != -1) {
		close(config->kq);
		config->kq = -1;
	}

	statusbuf = strdup("Released all resources, we cleaned up without "
	    "issue, we are done here.\n");
	*status = SVS_STATUS_SUCCESS;
	return statusbuf;
}

/*
 * Create a status report built from the information contained in our service
 * list. We construct an output and place it in a buffer. We then send the
 * buffer to our responder.
 */
static char *
provide_status(struct fscd_cfg *config, uint32_t *status)
{
	struct service *svs;
	char *statusbuf;
	size_t offset, remaining;
	int written;

	offset = 0;
	statusbuf = malloc(SVS_MAX_MSG);
	if (statusbuf == NULL) {
		statusbuf = strdup("Not able to allocate memory while "
		    "preparing to send status data.\n");
		*status = SVS_STATUS_INTERNAL_ERROR;
		return statusbuf;
	}

	/* First, our information. */
	written = snprintf(statusbuf + offset, SVS_MAX_MSG - offset,
	    "The fscd pid is %d.\n", getpid());

	if (written < 0 || (size_t)written >= SVS_MAX_MSG - offset) {
		free(statusbuf);
		statusbuf = strdup("Size of message is overflowing when "
		    "attempting to send information.\n");
		*status = SVS_STATUS_INTERNAL_ERROR;
		return statusbuf;
	}
	offset += (size_t)written;

	/* XXX: Add back my line kplsthx. */
	written = snprintf(statusbuf + offset, SVS_MAX_MSG - offset,
	    "%-4s %-20s %-20s %-52s %-6s %-7s %-10s %-5s\n",
	    "ID", "Service", "Jail", "pidfile", "R Int",
	    "R Count", "Restarting", "PID\n");

	if (written < 0 || (size_t)written >= SVS_MAX_MSG - offset) {
		free(statusbuf);
		statusbuf = strdup("Size of message is overflowing when "
		   "attempting to send information.\n");
		   *status = SVS_STATUS_INTERNAL_ERROR;
		   return statusbuf;
	}
	offset += (size_t)written;

	/* Now add our process and PID information. */
	pthread_mutex_lock(&config->service_mtx);
	SLIST_FOREACH(svs, &config->service_list, next) {
		if (offset >= SVS_MAX_MSG) {
			pthread_mutex_unlock(&config->service_mtx);
			free(statusbuf);
			statusbuf = strdup("We overflowed the message "
			    "buffer. My bad ...");
			*status = SVS_STATUS_FAILURE;
			return statusbuf;
		}

		/*
		 * Sometimes a restart is too fast to register, maybe we
		 * should just rely on the PID being set to -1?
		 */
		remaining = SVS_MAX_MSG - offset;
		written = snprintf(statusbuf + offset, remaining,
			"%-4ju %-20.20s %-20.20s %-52.52s %-6d %-7d "
			    "%-10s %-5d\n",
			    (uintmax_t)svs->svs_id,
			    svs->svname,
			    display_or_na(svs->jailname),
			    display_or_na(svs->pidfile),
			    svs->retry_int,
			    svs->retry_cnt,
			    svs->restarting ? "Yes" : "No",
			    svs->my_procdata.pid);

		if (written < 0 || (size_t)written >= remaining) {
			pthread_mutex_unlock(&config->service_mtx);
			free(statusbuf);
			statusbuf = strdup("Unable to write status data to "
			    "the buffer.\n");
			*status = SVS_STATUS_INTERNAL_ERROR;
			return statusbuf;
		}
		offset += (size_t)written;
	}
	pthread_mutex_unlock(&config->service_mtx);

	*status = SVS_STATUS_SUCCESS;
	return statusbuf;
}

/*
 * Try to get process information based on information we have.
 * If the service has a pidfile, try that.
 * If that fails, try the jailname as a unique identifier.
 * If there is no jail, fall back to the name.
 *
 * Any PID we obtain is checked against what the kernel knows.
 *
 * If successful, return a populated procdata structure
 * If failure, return a structure with PID of -1.
 */
static struct procdata
fill_svs_procinfo(struct service *svs)
{
	pid_t ourpid;
	struct procdata svspids = {0};
	struct kinfo_proc *kp;

	/* Safe default. */
	ourpid = svspids.pid = -1;

	/* Do we have a valid pidfile string? Try it! */
	if (svs->pidfile != NULL)
		ourpid = get_pid_fromfile(svs->pidfile);

	if (ourpid <= 0 && svs->jailname != NULL)
		ourpid = get_pid_fromjail(svs->jailname, svs->svname);

	/* This last method is how we obtained it historically. */
	if (ourpid <= 0)
		ourpid = get_pid_fromservice(svs->svname);

	/* Hopefully we got a real PID. Try it. */
	if (ourpid > 0)
		kp = kinfo_getproc(ourpid);
	else
		kp = NULL;

	/*
	 * Using kinfo_getproc() proves a service exists, not that
	 * it is really "our" service. Maybe do a name check at
	 * some point ...
	 */
	if (kp != NULL) {
		/* The pid was valid, load in the procdata. */
		svspids.pid = kp->ki_pid;
		svspids.ppid = kp->ki_ppid;
		svspids.sid = kp->ki_sid;
		svspids.pgid = kp->ki_pgid;
		free(kp);
	} else {
		/* It was not a real process. */
		printlog(LOG_ERR, "Could not obtain a valid PID for "
		    "service %s.", svs->svname);
	}
	return svspids;
}

/*
 * Attempt to get the pid from a jail name. In this case, a
 * pidfile had not been provided to us during registration.
 * Adding jail support removed the unique identifier from a
 * service name. Now, a jail can be an additional identifier.
 * So we start with the most important, a pidfile, best way
 * to know. Then we try to use jailname and service name. Finally,
 * we try the service name.
 */
static pid_t
get_pid_fromjail(const char *jailname, const char *svname)
{
	pid_t ourpid;
	int jid;
	char *jailpath, *tmpstr, *pidinput;
	char piddata[80], line[32], tmpline[80];
	FILE *pfile;

	ourpid = -1;
	jailpath = NULL;

	jid = jail_getv(0, "name", jailname, "path", &jailpath);

	if (jid == -1) {
		/* Oh no, guess we cannot continue. */
		printlog(LOG_ERR, "Could not construct jail path while "
		    "getting PID information.");
		return -1;
	}

	if (jailpath != NULL) {
		snprintf(piddata, sizeof(piddata), "%s/var/run/%s.pid",
		    jailpath, svname);

		pfile = fopen(piddata, "r");
		if (pfile != NULL) {
			if (fgets(line, sizeof(line), pfile) != NULL) {
				line[strcspn(line, "\r\n")] = '\0';
				ourpid = get_pid(line);
				if (ourpid > 0) {
					fclose(pfile);
					free(jailpath);
					return ourpid;
				}
			}
			fclose(pfile);
		}
		free(jailpath);
	}

	/* That did not work. Try calling service with -j. */
	snprintf(piddata, sizeof(piddata), "service -j %s %s status",
	    jailname, svname);

	/* Note to self: piddata and pidinput are not great. */
	pfile = popen(piddata, "r");
	if (pfile == NULL) {
		printlog(LOG_ERR, "Failed to obtain jailed service PID "
		    "through service -j for %s in %s jail.",
		    svname, jailname);
		return -1;
	}

	if (fgets(tmpline, sizeof(tmpline), pfile) != NULL) {
		if (strstr(tmpline, "_enable to YES in") != NULL) {
			pclose(pfile);
			return -1;
		}
		for (pidinput = strtok_r(piddata, " .,\t\n", &tmpstr);
			pidinput != NULL;
			pidinput = strtok_r(NULL, " .,\t\n", &tmpstr)) {

			/* See if we got an integer. */
			ourpid = get_pid(pidinput);
			if (ourpid > 0)
				break;
		}
	}

	pclose(pfile);
	if (ourpid > 0)
		return ourpid;

	return -1;
}

/*
 * Read and return the PID from a pidfile provided by the client.
 *
 * This function expects the pidfile string to have readable
 * data. Do not call otherwise. All checks should have been complete
 * before ever asking for this information.
 */
static pid_t
get_pid_fromfile(const char *pidfile)
{
	pid_t ourpid;
	char line[32];
	struct stat realfile;
	FILE *pfile;

	ourpid = -1;

	/*
	 * We are guaranteed that pidfile contains a valid string, but not
	 * a valid file. It may not even exist until the service has been
	 * started. Check that it exists.
	 */
	if (stat(pidfile, &realfile) == -1) {
		printlog(LOG_ERR, "The expected pidfile does not exist.");
		return -1;
	}

	if (!S_ISREG(realfile.st_mode)) {
		printlog(LOG_ERR, "The supplied pidfile is not a real file!");
		return -1;
	}

	pfile = fopen(pidfile, "r");
	if (pfile == NULL) {
		printlog(LOG_ERR, "Unable to open pidfile for reading.");
		return -1;
	}

	if (fgets(line, sizeof(line), pfile) == NULL) {
		/* Our fgets call failed. */
		printlog(LOG_ERR, "Unable to read pidfile: %s.", pidfile);
		fclose(pfile);
		return -1;
	}

	fclose(pfile);

	line[strcspn(line, "\r\n")] = '\0';
	ourpid = get_pid(line);

	if (ourpid > 0)
		return ourpid;

	return -1;
}

/*
 * Try to get a PID from the "status" parameter from service(8). This
 * method is less precise compared to using a pidfile as not every
 * service file produces predictable output. We do our best to get
 * get it right though.
 *
 * XXX: This should probably *also* know about jails just because
 * we can fall back to it when a jail service has not started yet
 * and we end up with the host version (which is only fine when
 * the host is not running the same service).
 */
static pid_t
get_pid_fromservice(const char *svname)
{
	pid_t ourpid;
	char pinput[LINE_MAX], errorstr[LINE_MAX];
	char *cmdstr, *pinputp, *tmpstr;
	FILE *pp;

	ourpid = -1;

	/* Well, that did not work out for us. Try service. */
	if (asprintf(&cmdstr, SERVICE " %s " STATUS, svname) <= 0) {
		if (strerror_r(errno, errorstr, sizeof(errorstr)))
			printlog(LOG_ERR, "asprintf failed: %s", svname,
			    errorstr);
		else
			printlog(LOG_ERR, "asprintf failed: %s", svname);
		return -1;
	}

	pp = popen(cmdstr, "r");
	free(cmdstr);
	if (pp == NULL) {
		if (strerror_r(errno, errorstr, sizeof(errorstr)) == 0)
			printlog(LOG_ERR, "popen failed: %s: %s.", svname,
			    errorstr);
		else
			printlog(LOG_ERR, "popen failed for %s.", svname);
		return -1;
	}

	/*
	 * If we receive "_enable to YES in" then the service is unlikely
	 * to be enabled in rc.conf. Return "NULL" in that case.
	 */
	while (fgets(pinput, sizeof(pinput), pp) != NULL) {
		if (strstr(pinput, "_enable to YES in") != NULL) {
			pclose(pp);
			return -1;
		}

		/*
		 * Scan the output for a separated list of numbers assuming
		 * they are PIDs. The service name may be different from the
		 * start/stop file name.
		 */
		for (pinputp = strtok_r(pinput, " .,\t\n", &tmpstr);
			pinputp != NULL;
			pinputp = strtok_r(NULL, " .,\t\n", &tmpstr)) {

			ourpid = get_pid(pinputp);

			if (ourpid > 0)
				break;
		}
	}

	pclose(pp);
	if (ourpid > 0)
		return ourpid;

	return -1;
}

/*
 * Remove the monitored kqueue event. If we can remove it, or if
 * the event did not exist, return 0. If it did exist and cannot
 * be removed, return -1.
 */
static int
kq_unregister(struct fscd_cfg *config, pid_t svspid)
{
	struct kevent kq_events;

	/* Clear any previous errno before proceeding. */
	errno = 0;
	memset(&kq_events, 0, sizeof(struct kevent));

	EV_SET(&kq_events, svspid, EVFILT_PROC, EV_DELETE,
	    0, 0, NULL);

	if (kevent(config->kq, &kq_events, 1, NULL, 0, NULL) == -1) {
		if (errno == ENOENT)
			return 0;

		printlog(LOG_ERR, "Unable to remove kqueue event for PID: "
		    "%d, received %s.", svspid, strerror(errno));
		return -1;
	}

	/* If we are here, the event existed but could not be removed. */
	return 0;
}

/*
 * This handy dandy compare tries to avoid using strcmp() calls
 * if they are not needed. It checks the first character and
 * if they don't match, return -1. If they match, return 0.
 *
 * Insert "I am very smart" meme here ...
 */
static int
fscd_cmp(const char *one, const char *two)
{
	/* We are trying to be clever and skip a function call. */
	if ((one == NULL) || (two == NULL))
		return -1;

	/*
	 * It was hard to not use --3 here to try and get
	 * a small joke in. I will show myself out.
	 */
	if (one[0] == two[0] && strcmp(one, two) == 0)
		return 0;
	else
		return -1;
}

/*
 * This useful little function just chooses whether to print
 * a value or a dash. A modern marvel.
 */
static const char *
display_or_na(const char *value)
{
	if (value != NULL)
		return value;
	else
		return "N/A";
}

/*
 * This is just a little numeric option checker. Return a numeric
 * value from a string or -1. Note that "0" is a legit value but
 * but negatives are a no-no. The reason is that most of this is
 * designed to get (primarily - soon only?) retry count and retry
 * interval which could both be 0 (but not recommended).
 *
 * XXX: The zero comment above needs some kind of realistic rule for
 * these options. Using zero or one (possibly up to ten) will not
 * allow enough time to perform a restart, get pid, re-register as
 * the start will slow it down. Having retry intervals as near-instant
 * restart times is bad. Zero should be for "disable this feature"
 * in the future. The defaults are reasonable, but we need to establish
 * reasonable as a predicate fact here.
 */
static int
get_int(const char *val)
{
	long retval;
	char *out;

	if (val == NULL || *val == '\0')
		return -1;

	if (isspace((unsigned char)*val))
		return -1;

	/* Be safe and reset errno. */
	errno = 0;
	retval = strtol(val, &out, 10);

	if (errno == ERANGE || out == val || *out != '\0')
		return -1;

	if (retval < INT_MIN || retval > INT_MAX)
		return -1;

	if (retval < 0)
		return -1;

	return (int)retval;
}

/*
 * A get_pid similar to get_int but for pid_t types that is not limited
 * to the int type. In fairness, on FreeBSD, pid_t is an ordinary int
 * type. However, I want to avoid making an assumption about the real
 * relationship between pid_t and int types. For this, strtonum() is
 * used over strtol in get_int(). Why did I do that again? ... I
 * think it is my own historical knowledge of C.
 */
static pid_t
get_pid(const char *val)
{
	const char *errstr;
	long long retval;
	pid_t pid;

	if (val == NULL || *val == '\0')
		return -1;

	retval = strtonum(val, 1, LLONG_MAX, &errstr);
	if (errstr != NULL)
		return -1;

	pid = (pid_t)retval;

	/* Be sure the conversion to pid_t did not truncate! */
	if ((long long)pid != retval)
		return -1;

	return pid;
}

/*
 * Sanitize client input...
 * All standard rc.d scripts use lower case. Some may
 * have numerals, some jails may have dashes or capitals,
 * etc. Try to work with realistic naming conventions while
 * avoiding bad input.
 */
static int
valid_noun(const char *noun)
{
	const unsigned char *p;

	if (noun == NULL || *noun == '\0')
		return -1;

	for (p = (const unsigned char *)noun; *p != '\0'; p++) {
		if ((*p >= 'a' && *p <= 'z') ||
		    (*p >= 'A' && *p <= 'Z') ||
		    (*p >= '0' && *p <= '9') ||
		    (*p == '_' || *p == '-' || *p == '.'))
			continue;
		return -1;
	}
	return 0;
}

/*
 * Make a clean shutdown. XXX: This does not do what it says it does.
 * Empty the list, free all services, close the kqueue, and unlink socket.
 */
static void
fscd_shutdown(int exitcode)
{
	printlog(LOG_INFO, "fscd shutdown requested.");
	(void)unlink(socketname);

#if defined(__FreeBSD__)
	if (pfh && pidfile_remove(pfh))
		err(1, "pidfile_remove");
#endif
	exit(exitcode);
}

/*
 * Handle a signal.
 * XXX: Currently, there's no signal handling except for shutting
 * down on the registered signals. There might be some in the future.
 */
static void
handle_sig(int sig)
{
	sig = 1;
	fscd_shutdown(sig);
}

/*
 * On pipe errors, don't exit.
 */
static void
ignore_sig(int sig)
{
	if (sig == SIGPIPE)
		printlog(LOG_ERR, "Received broken pipe.");
	return;
}
