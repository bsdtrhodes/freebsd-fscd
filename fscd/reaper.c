/*-
 * Copyright (c) 2026 Tom Rhodes. All rights reserved.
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

#include <sys/procctl.h>

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stddef.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <syslog.h>

#include "fscd.h"

/*
 * Call me with the lock held and svs->cleaning == 1.
 * Try to clean up after the service exited and leaves
 * children around.
 */
int
cleanup_svs(struct fscd_cfg *config, uint64_t svsid)
{
	struct service *svs;
	pid_t svspid, subtree;
	int error;

	svs = get_service_by_id(config, svsid);
	if (svs == NULL) {
		printlog(LOG_NOTICE, "Cleaner could not find the service.");
		return CLEANUP_ERROR;
	}

	svspid = svs->my_procdata.pid;

	/* Try to gather the service subtree. */
	subtree = gibbet(svspid);

	if (subtree == 0)
		return CLEANUP_DONE;

	if (subtree < 0)
		return CLEANUP_ERROR;

	/* Request termination. */
	error = gallows(subtree);

	if (error == -1)
		return CLEANUP_ERROR;

	return CLEANUP_DONE;
}


/*
 * This will eventually be a global reaper health check. For now,
 * just tell us if we have descendents.
 */
int
enshroud(void)
{
	struct procctl_reaper_status rs;

	if (procctl(P_PID, 0, PROC_REAP_STATUS, &rs) < 0) {
		printlog(LOG_ERR, "Cannot get reaper status.");
		return -1;
	}

	return (rs.rs_descendants > 0);
}

/* This is a first try to clean descendents.
Very naughty procs go to sacrificium() for kill */
int
gallows(pid_t subtree)
{
	struct procctl_reaper_kill rk = {0};

	rk.rk_sig = SIGTERM;
	rk.rk_flags = REAPER_KILL_SUBTREE;
	rk.rk_subtree = subtree;

	/* XXX: We should NOT escalate here!!! */
	if (procctl(P_PID, 0, PROC_REAP_KILL, &rk) == -1) {
		/* Deal with error. */
	}
printlog(LOG_ERR, "SIGTERM: %u processes signalled; failed PID: %d",
	    rk.rk_killed, rk.rk_fpid);

	return 0;
}

/* Clear zombies, validate pids, send to gallows(). */
pid_t
gibbet(pid_t svspid)
{
	size_t maxpids;
	pid_t subtree;
	struct procctl_reaper_pidinfo *pids;
	struct procctl_reaper_pids rpids;
	struct procctl_reaper_status rs = {0};

	subtree = -1;

	/* Check on our status. */
	if (procctl(P_PID, 0, PROC_REAP_STATUS, &rs) < 0 ) {
		printlog(LOG_ERR, "Cannot get reaper status.");
		return -1;
	}

	/*
	 * Dynamically get maxpids based on descendants to avoid overflow.
	 */
	maxpids = rs.rs_descendants;
	pids = calloc(maxpids, sizeof(*pids));

	if (pids == NULL) {
		free(pids);
		return -1;
	}

	if (maxpids == 0)
		return 0;

	if (maxpids > UINT_MAX)
		return -1;


	rpids.rp_count = (u_int)maxpids;
	rpids.rp_pids = pids;

	/* Get children */
	if (procctl(P_PID, 0, PROC_REAP_GETPIDS, &rpids) == -1) {
		printlog(LOG_ERR, "Failure in: PROC_REAP_GETPIDS!");
		free(pids);
		return -1;
	}

	/* Go through until this flag is no longer set. */
	for (size_t i = 0; i < maxpids; i++) {
		if ((pids[i].pi_flags & REAPER_PIDINFO_VALID) == 0)
			break;

		if (pids[i].pi_pid == svspid) {
			subtree = pids[i].pi_subtree;
			break;
		}
	}
	free(pids);
	return subtree;
}

/* Child reaping happens here. */
int
grim_reaping(void)
{
	pid_t svspid;
	int status;
	int reapcnt;

	reapcnt = 0;

	for (;;) {
		svspid = waitpid(-1, &status, WNOHANG);
		if (svspid > 0) {
			/* Successful reap, do we want exist status? */
			reapcnt++;
			continue;
		}

		if (svspid == 0)
			break;

		if (errno == EINTR)
			continue;

		if (errno == ECHILD)
			break;

		printlog(LOG_ERR, "Error with waitpid: %s", strerror(errno));
		return -1;
	}
	return reapcnt;
}

/* Start a reaper that will sow reap-able procs. */
int
procsow(struct fscd_cfg *config)
{
	/* Get a reaper going. Get the joke? */
	if (procctl(P_PID, 0, PROC_REAP_ACQUIRE, NULL) < 0) {
		printlog(LOG_ERR, "Unable to acquire reaper status.");
		return -1;
	}

	/* Set us up now. */
	config->reaper_acquired = 1;
	return 0;
}

/* Final death is here. */
int
sacrificium(pid_t subtree)
{
	struct procctl_reaper_kill rk = {0};

	rk.rk_sig = SIGKILL;
	rk.rk_flags = REAPER_KILL_SUBTREE;
	rk.rk_subtree = subtree;

	if (procctl(P_PID, 0, PROC_REAP_KILL, &rk) == -1) {
		/* Oh sweet summer child, you are a problem. */
		printlog(LOG_ERR, "Child was left after sigkill, investigate!");
		return -1;
	}
	return 0;
}
