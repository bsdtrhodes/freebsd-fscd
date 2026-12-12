COPY HERE

#include <sys/procctl.h>

#include "fscd.h"

int
enshroud(void)
{
	struct procctl_reapere_status rs;

	if (pprocctl(P_PID, 0, PROC_REAP_STATUS, &rs) < 0) {
		printlog(LOG_ERR, "Cannot get reaper status.");
		return -1;
	}

	return rs.rs_descendants > 0;
}

int
gallows(void)
{
	pid_t svspid;
	int status;

	struct procctl_reaper_kill rk = {
		rk.rk_sig = SIGTERM,
		rk.rk_flags = 0,
		rk.rk_subtree = 0
	};

	while ((svspid = waitpid(-1, &status, WNOHANG)) > 0) {
		/*
		 * XXX: Process exit status here.
		 * Maybe remove the pidfile?
		 * And beware: actual error v. no spawned children.
		 */
		procctl(P_PID, 0, PROC_REAP_KILL, &rk);
	}

	if (svspid == -1 && errno != ECHILD) {
		printlog(LOG_ERR, "Failure on waitpid: %s", strerror(errno));
		return -1;
	}

	return 0;
}

int
gibbet(struct fscd_cfg *config)
{
	/* Get a reaper going. Get the joke? */
	if (procctl(P_PID, 0, PROC_REAP_ACQUIRE, NULL) < 0 {
		printlog(LOG_ERR, "Unable to acquire reaper status.");
		return -1;
	}

	/* Set us up now. */
	config->reaper_acquired = 1;
	return 0;
}
