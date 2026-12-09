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
 */

/*
 * query.c - a collection of methods to query information
 * from lists, files, and other sources.
 */

#include <sys/param.h>
#include <sys/jail.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/user.h>

#include <errno.h>
#include <jail.h>
#include <libutil.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#include "fscd.h"

/*
 * This helper function will return a service pointer and should
 * be called with the lock held. The returned service structure will
 * not point to a valid service if a service is not found.
 *
 * This function must be called with the lock held.
 */
struct service *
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
struct service *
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
struct service *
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
struct retry_entry *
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
struct procdata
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
pid_t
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
pid_t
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
pid_t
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
 * A get_pid similar to get_int but for pid_t types that is not limited
 * to the int type. In fairness, on FreeBSD, pid_t is an ordinary int
 * type. However, I want to avoid making an assumption about the real
 * relationship between pid_t and int types. For this, strtonum() is
 * used over strtol in get_int(). Why did I do that again? ... I
 * think it is my own historical knowledge of C.
 */
pid_t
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
