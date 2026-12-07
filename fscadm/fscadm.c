/*-
 * Copyright (c) 2009-2026 Tom Rhodes. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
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
 * $Id: fscadm.c 2063 2013-06-03 14:03:41Z bsdtrhodes $
 */

/*
 * fscadm - control utility for FreeBSD services monitoring
 * named after the Solaris version with a similar name.
 */

#include <sys/cdefs.h>
__FBSDID("$FreeBSD$");

#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/jail.h>
#include <sys/types.h>
#include <sys/un.h>
#include <err.h>
#include <errno.h>
#include <limits.h>
#include <paths.h>
#include <pwd.h>
#include <jail.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <syslog.h>
#include <unistd.h>

#ifndef SYSCONFDIR
#define SYSCONFDIR "/usr/local/etc/"
#endif

#define SOCK_PATH _PATH_VARRUN "fscd.sock"
#define CONF_FILE SYSCONFDIR "fscd.conf"
#define VERSION "1.4"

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

/* Service response (from fscd) */
struct svs_response {
	uint32_t version;
	uint32_t status;
	uint32_t length;
};

struct svs_request {
	uint32_t action;
	const char *name;
	const char *pidfile;
	const char *jailname;
	const char *retryint;
	const char *retrycnt;
};

static void	usage(void);
static void	version(void);
static size_t	load_packet(char *, size_t, size_t, uint32_t, const char *);
static int	packet_dispatcher(const struct svs_request *);
static int	dispatch_enable(char *, char *, char *, char *, char *);
static int	dispatch_alter(uint32_t, char *);
static int	dispatch_verbonly(uint32_t action);
static struct	svs_header build_header(uint32_t, size_t);
static int	update_config(char *, int);
static int	add_config(char *);
static int	remove_config(char *);
static int	config_matcher(char *, char *);
static ssize_t	fscd_connect(char *, size_t, struct svs_response *, char **);
static ssize_t	format_response(int, struct svs_response *, char **reply);

static char *socketname = NULL;

/*
 * We expect input to be along the lines of:
 * fscadm flags verb service.
 * Perform various checks for proper arguments and
 * their ordering. Pass the request along a given route.
 */
int
main(int argc, char *argv[])
{
	int ch, update, error, haspid, jailed, action;
	char *jailname, *pidfile, *verb, *service, *retryint, *retrycnt;

	/* Set some default variables to be safe. */
	action = error = haspid = jailed = update = 0;
	jailname = pidfile = retryint = retrycnt = service = NULL;

	/* Check and parse arguments first */
	while ((ch = getopt(argc, argv, "Vwi:j:p:r:s:")) != -1)
		switch (ch) {
			case 'V':
				version();
				break;
			case 'i':
				/* Get the restart interval. */
				if (asprintf(&retryint, "%s", optarg) < 0)
					err(1, "asprintf");
				break;
			case 'j':
				/* Check Jail Name? */
				if (asprintf(&jailname, "%s", optarg) < 0)
					err(1, "asprintf");
				jailed = 1;
				break;
			case 'p':
				/* Get pidfile string. */
				if (asprintf(&pidfile, "%s", optarg) < 0)
					err(1, "asprintf");
				haspid = 1;
				break;
			case 'r':
				/* Get retry count. */
				if (asprintf(&retrycnt, "%s", optarg) < 0)
					err(1, "asprintf");
				break;
			case 's':
				if (asprintf(&socketname, "%s", optarg) < 0)
					err(1, "asprintf");
				break;
			case 'w':
				update = 1;
				break;
			default:
				usage();
				break;
		}
	argc -= optind;
	argv += optind;

	if (argc == 0) {
		usage();
		exit(EX_USAGE);
	}

	/* For a little bit of easier reading. */
	if (argc >= 1) {
		verb = argv[0];
		if (argc >= 2) {
			service = argv[1];
		}
	}

	/*
	 * If jailed but no jail name was provided, exit. It was probably
	 * an accident. If both, make sure the jail exists before doing
	 * anything further.
	 */
	if (jailed) {
		if (jailname == NULL)
			errx(1, "The jailname may not be empty.");
		if (jail_getid(jailname) < 0)
			errx(1, "Unknown jail: %s", jailname);
		if (strcmp(verb, "enable") != 0)
			/* XXX: enable || disable! MOVE this down then we do a number check! */
			errx(EX_USAGE, "The -j option is only available for "
			    "the enable command.");
	}

	/* If a pidfile is provided, it must both exist and be a regular file */
	if (haspid) {
		if (pidfile == NULL)
			errx(EX_USAGE, "The -p option requires a real pidfile.");
	}

	/* If we were supplied a socket, use it, otherwise, global. */
	if (!socketname && asprintf(&socketname, "%s", SOCK_PATH) < 0)
		err(EX_OSERR, "asprintf");

	/* Do a compare once for everything. */
	if (strcmp(verb, "enable") == 0)
		action = VENABLE;
	else if (strcmp(verb, "resume") == 0)
		action = VRESUME;
	else if (strcmp(verb, "disable") == 0)
		action = VDISABLE;
	else if (strcmp(verb, "status") == 0) {
		if (argc != 1)
			usage();
		action = VSTATUS;
	} else if (strcmp(verb, "shutdown") == 0) {
		if (argc != 1)
			usage();
		action = VSHUTDOWN;
	} else if (verb == NULL)
		/*
		 * The status and shutdown verbs pass the earlier check,
		 * now, there can be no doubt, a verb is not coming.
		 */
		errx(EX_USAGE, "A verb is required to continue.");

	/* Some final defaults (if they are not supplied) before moving on. */
	if (retryint == NULL)
		retryint = strdup("60");
	if (retrycnt == NULL)
		retrycnt = strdup("5");

	/*
	 * Route the user's request here, if a configuration file update
	 * was requested, we fall through that activity after sending the
	 * request to the server.
	 */
	switch (action) {
		case VENABLE:
			error = dispatch_enable(service, pidfile, jailname, retryint, retrycnt);
			break;
		case VDISABLE:
			error = dispatch_alter(action, service);
			break;
		case VRESUME:
			error = dispatch_alter(action, service);
			break;
		case VSTATUS:
			error = dispatch_verbonly(action);
			break;
		case VSHUTDOWN:
			error = dispatch_verbonly(action);
			break;
		default:
			usage();
	}

	if (update) {
		if (argc <= 1)
			usage();
		if (action == VENABLE || action == VDISABLE)
			error = update_config(service, action);
	}
	exit(EXIT_SUCCESS);
}

/*
 * Prepare an enable header to dispatch. Enable is used when adding
 * a service and we gather all passed information. Note that if a
 * retry count or retry interval is not provided, they are set to
 * a safe default before coming here.
 */
static int
dispatch_enable(char *name, char *pidfile, char *jailname,
    char *retryint, char *retrycnt)
{
	struct svs_request enable_request = {0};

	enable_request.action = VENABLE;
	enable_request.name = name;
	enable_request.pidfile = pidfile;
	enable_request.jailname = jailname;
	enable_request.retryint = retryint;
	enable_request.retrycnt = retrycnt;

	return packet_dispatcher(&enable_request);
}

/*
 * Prepare an alter header. Note that an alteration does not allow for
 * an update to jail, pidfile, or the retry count and retry intervals
 * for an existing service. Maybe that is something we can add in the
 * future if it would be desired.
 */
static int
dispatch_alter(uint32_t action, char *name)
{
	struct svs_request alter_request = {0};

	alter_request.action = action;
	alter_request.name = name;

	if (action != VDISABLE && action != VRESUME)
		exit(EX_USAGE);

	return packet_dispatcher(&alter_request);
}

/*
 * Prepare a header for single verb entries, such as shutdown or
 * status. These do not need TVLs as they are a single request
 * to the server.
 */
static int
dispatch_verbonly(uint32_t action)
{
	struct svs_request verbonly = {0};

	verbonly.action = action;

	if (action != VSTATUS && action != VSHUTDOWN)
		exit(EX_USAGE);

	return packet_dispatcher(&verbonly);
}

/*
 * Build a header and the subsequent enable request. The
 * enable request only really needs a single "enable" message
 * but other options can go as well:
 *
 * pidfile: Use the pid stored in pidfile. Backup if "service status" fails.
 * jailname: Execute actions withing a given jail.
 * custcmd: FEATURE REQUEST use a custom start command.
 *
 * I expect the pidfile might be helpful for working within a jail since
 * all jail based requests will run through the kernel jail facility.
 * Our job is NOT to monitor a jail, but services within the jail.
 */
static int
packet_dispatcher(const struct svs_request *request)
{
	struct svs_header new_svs;
	struct svs_response resp_svs;
	char *buffer, *reply;
	size_t offset, total_size;
	ssize_t received;

	reply = NULL;

	/* We will know our buffer size based on options, set it up. */
	total_size = sizeof(struct svs_header);
	offset = sizeof(struct svs_header);

	/* If a service exists, do the mathy maths. */
	if (request->name != NULL) {
		total_size += sizeof(struct svs_tlv) +
		    strlen(request->name) + 1;
	}

	if (request->pidfile != NULL) {
		total_size += sizeof(struct svs_tlv) +
		    strlen(request->pidfile) + 1;
	}

	if (request->jailname != NULL) {
		total_size += sizeof(struct svs_tlv) +
		    strlen(request->jailname) + 1;
	}

	/* If we are doing an enable, increase size for more data. */
	if (request->action == VENABLE) {
		/* Add the retry interval and retry count. */
		total_size += sizeof(struct svs_tlv) +
		    strlen(request->retryint) + 1;
		total_size += sizeof(struct svs_tlv) +
		    strlen(request->retrycnt) + 1;
	}

	/* Unlikely, but be safe with our max message size. */
	if (total_size > SVS_MAX_MSG)
		errx(EX_DATAERR, "Message is too large.");

	/* The buffer will hold everything. */
	buffer = malloc(total_size);
	if (buffer == NULL)
		errx(EX_OSERR, "malloc");

	/* Get a header for this action. */
	new_svs = build_header(request->action,
	    total_size - sizeof(struct svs_header));
	memcpy(buffer, &new_svs, sizeof(new_svs));

	/* Add the service name if we have one. */
	if (request->name != NULL) {
		offset = load_packet(buffer, total_size, offset,
		    SVS_NAME, request->name);
	}

	/* If a pidfile was provided, add it. */
	if (request->pidfile != NULL)
		offset = load_packet(buffer, total_size, offset,
		    SVS_PIDFILE, request->pidfile);

	/* If we are going to be in a jail, do jail. */
	if (request->jailname != NULL)
		offset = load_packet(buffer, total_size, offset,
		    SVS_JAIL, request->jailname);

	/* These values are only for enable actions. */
	if (request->action == VENABLE) {
		/* Add the retry interval and retry count. */
		offset = load_packet(buffer, total_size, offset,
		    SVS_RETRYINT, request->retryint);
		offset = load_packet(buffer, total_size, offset,
		    SVS_RETRYCNT, request->retrycnt);
	}

	if (offset != total_size)
		errx(EX_SOFTWARE, "Packet length mismatch.");

	/* Send what we have over to the daemon, check for a reply. */
	received = fscd_connect(buffer, total_size, &resp_svs, &reply);
	if (received < 0) {
		free(buffer);
		err(EX_OSERR, "fscd_connect");
	}

	/* Print the response we got back from the server. */
	if (reply != NULL) {
		printf("%s", reply);
		free(reply);
	}

	free(buffer);
	return 0;
}

/*
 * Make a header, it reduces typing. :)
 */
static struct svs_header
build_header(uint32_t action, size_t length)
{
	struct svs_header header;

	header.version = SVS_PROTO_VER;
	header.action = action;
	header.length = (uint32_t)length;

	return header;
}

/*
 * XXX: Old format.
 * Just route our selected file update request.
 */
static int
update_config(char *name, int action)
{
	/*
	 * We do not care if file exists, that is checked properly
	 * by whatever function we fall into when it goes to access
	 * it for modification.
	 */
	int error = 0;

	/* Route based on action. */
	switch (action) {
		case VENABLE:
			error = add_config(name);
			break;
		case VDISABLE:
			error = remove_config(name);
			break;
		default:
			usage();
			break;
	}
	return error;
}

/*
 * XXX: Old format.
 * A service addition was requested, do it.
 */
static int
add_config(char *name)
{
	char line[80], cname[] = CONF_FILE;
	FILE *cfile;

	cfile = NULL;

	cfile = fopen(cname, "r+");
	if (cfile == NULL) {
		warnx("Unable to open configuration file");
		return -1;
	}

	while (fgets(line, sizeof(line), cfile) != NULL) {
		if (config_matcher(line, name)) {
			warnx("Service already exists in the configuration "
			    "file.");
			 fclose(cfile);
			 return -1;
		}
	}

	/*
	 * If we are here, we did not find a duplicate entry, disabled
	 * or not. Maybe it could just uncomment that one instead of just
	 * appending it at the end.
	 */
	if (ferror(cfile)) {
		warnx("Error reading configuration file.");
		fclose(cfile);
		return -1;
	}

	if (fseek(cfile, 0, SEEK_END) != 0 ) {
		warnx("Unable to seek to the end of the configuration file.");
		fclose(cfile);
		return -1;
	}

	if (fprintf(cfile, "%s\n", name) < 0) {
			warnx("Unable to write to configuration file.");
			fclose(cfile);
			return -1;
	}

	if (fclose(cfile) != 0) {
			warnx("Unable to close configuration file");
			return -1;
	}

	return 0;
}

/*
 * XXX: Old format.
 * A service removal was requested, copy and remove.
 */
static int
remove_config(char *name)
{
	int tfd, ffailed, len, newline;
	char buf[80], tmpname[] = SYSCONFDIR "fscd.conf.XXXXXX";
	struct stat st;
	char cname[] = CONF_FILE;
	FILE *cfile, *tfile;

	cfile = tfile = NULL;

	if ((tfd = mkstemp(tmpname)) == -1) {
		warnx("Unable to create temporary file.");
		return -1;
	} else if ((tfile = fdopen(tfd, "w")) == NULL) {
		warnx("Unable to open temporary file.");
		close(tfd);
		unlink(tmpname);
		return -1;
	} else if ((cfile = fopen(cname, "r")) == NULL) {
		warnx("Unable to open configuration file.");
		fclose(tfile);
		unlink(tmpname);
		return -1;
	} else if (stat(cname, &st) == -1) {
		warn("Unable to stat configuration file.");
		fclose(cfile);
		fclose(tfile);
		unlink(tmpname);
		return -1;
	}

	/* Keep the original permissions. */
	if (fchmod(fileno(tfile), st.st_mode & 07777) == -1) {
		warnc(errno, "Unable to change permissions.");
		fclose(cfile);
		fclose(tfile);
		unlink(tmpname);
		return -1;
	}

	while (fgets(buf, sizeof(buf), cfile) != NULL) {
		len = strlen(buf);
		newline = (len > 0 && buf[len - 1] == '\n');
		if (newline)
			buf[len - 1] = '\0';
		if (strcmp(buf, name) == 0)
		continue;
		if (newline)
			buf[len - 1] = '\n';
		if (fputs(buf, tfile) == EOF) {
			warnx("Unable to write configuration.");
			fclose(cfile);
			fclose(tfile);
			unlink(tmpname);
			return -1;
		}
	}

	if (ferror(cfile)) {
		warnx("Error reading configuration file.");
		fclose(cfile);
		fclose(tfile);
		unlink(tmpname);
		return -1;
	}

	ffailed = 0;
	if (fclose(cfile) != 0) {
		warnx("Unable to close configuration file.");
		ffailed = 1;
	}

	if (fclose(tfile) != 0) {
		warnx("Unable to close "
		    "temporary configuration file.");
		ffailed = 1;
	}

	if (ffailed) {
		unlink(tmpname);
		return -1;
	} else if (rename(tmpname, cname) != 0) {
		warn("Unable to rename configuration file.");
		unlink(tmpname);
		return -1;
	}
	unlink(tmpname);
	return 0;
}

/*
 * This is just a little configuration file helper.
 */
static int
config_matcher(char *line, char *name)
{
	size_t len;

	if (line[0] == '#') {
		line++;
		if (line[0] == ' ')
			line++;
	}

	len = strlen(name);
	if (strncmp(line, name, len))
		return 0;
	return (line[len] == '\n' || line[len] == '\0');
}

/*
 * Load fields into our little packet. Once sent, the other side
 * will receive it and pass it to offload_packet for pulling
 * the required data.
 *
 * Note: The buffer should already be populated with a header
 * by this point. It is the responsibility of the caller to
 * have performed this action, otherwise, a malformed packet
 * will be sent.
 */
static size_t
load_packet(char *buffer, size_t capacity, size_t offset,
    uint32_t type, const char *val)
{
	struct svs_tlv tlv;
	size_t len;

	len = strlen(val) + 1;
	tlv.type = type;

	/* Check len against max. */
	if (len > UINT32_MAX)
		errx(EX_DATAERR, "TLV value too large.");

	/* Here, capacity is the total size and offset should not be larger. */
	if (offset > capacity || sizeof(tlv) > capacity - offset ||
	    len > capacity - offset - sizeof(tlv))
		errx(EX_DATAERR, "TLV exceeds packet capacity.");

	/* Cast, len must fit into a uint32_t) */
	tlv.length = (uint32_t)len;

	/* We checked buffer capacity, finish up. */
	memcpy(buffer + offset, &tlv, sizeof(tlv));
	offset += sizeof(tlv);

	memcpy(buffer + offset, val, len);
	offset += len;

	return offset;
}

/*
 * Print usage information.
 */
void
usage(void)
{
	printf("usage:  fscadm [flags] enable <service>\n"
			"	fscadm [flags] disable <service>\n"
			"	fscadm [flags] resume <service>\n"
			"	fscadm shutdown\n"
			"	fscadm status\n"
			"\n"
			"flags:\n"
			"	-i seconds	Retry interval in seconds\n"
			"	-j jail		Monitor service in the named jail.\n"
			"	-r count	Retry attempts before giving up.\n"
			"	-s S		Use socket S instead of the default.\n"
			"	-w		Write the status change to fscd.conf\n"
			"	-V		Print out version information.\n");
	exit(EX_USAGE);
}

/*
 * Print version information.
 */
void
version(void)
{
	fprintf(stderr, "fscadm version: %s\n", VERSION);
	fprintf(stderr, "fscadm protocol: %d\n", SVS_PROTO_VER);
	exit(EX_USAGE);
}

/*
 * The new way where we send header + datagram to the fscd(8)
 * socket. Maybe I should document this further, extrapolate
 * all the documentation on states, locking, and headers into
 * a single payload.
 *
 * A note on implementation: The caller is responsible for constructing
 * a valid request and ensuring that its header and payload are
 * consistent. We will be enforcing the maximum permitted message
 * size before transmission.
 */
static ssize_t
fscd_connect(char *buffer, size_t total_size,
    struct svs_response *response, char **reply)
{
	int s, len;
	struct sockaddr_un remote;
	struct iovec iov;
	struct msghdr msg;
	ssize_t rec_bytes;

	/* Start off safe. */
	if (total_size < sizeof(struct svs_header) ||
	    total_size > SVS_MAX_MSG)
		errx(EX_DATAERR, "Invalid request size.");

	if ((s = socket(PF_LOCAL, SOCK_SEQPACKET, 0)) == -1)
		err(EX_OSERR, "socket");

	memset(&remote, 0, sizeof(remote));
	remote.sun_family = PF_LOCAL;

	if (strlcpy(remote.sun_path, socketname, sizeof(remote.sun_path)) >=
	    sizeof(remote.sun_path))
		errx(EX_CONFIG, "Socket path is too long.");

	len = offsetof(struct sockaddr_un, sun_path) +
	    strlen(remote.sun_path) +1;

	if (connect(s, (struct sockaddr *)&remote, len) == -1)
		err(EX_OSERR, "connect");

	/* Describe what our complete request looks like. */
	memset(&msg, 0, sizeof(msg));

	/* The manual page lays out what iov should look like, follow. */
	iov.iov_base = buffer;
	iov.iov_len = total_size;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	/* Send one complete socket record. */
	rec_bytes = sendmsg(s, &msg, 0);

	/* Check the return, this is rather critical. */
	if (rec_bytes == -1)
		err(EX_OSERR, "sendmsg");

	/* Check for incomplete requests here, be safe. */
	if ((size_t)rec_bytes != total_size)
		errx(EX_IOERR, "Incomplete request transmitted");

	/*
	 * Receive handling begins here, and begins with allocating
	 * enough space for the maximum response possible, even if the
	 * maximum response is a rather large size, we may be managing
	 * many services across many jails.
	 */
	rec_bytes = format_response(s, response, reply);

	close(s);
	return rec_bytes;
}

/*
 * Receive a response packet and process the response.
 */
static ssize_t
format_response(int s, struct svs_response *response, char **reply)
{
	struct iovec iov;
	struct msghdr msg;
	char *recbuf;
	ssize_t rec_bytes;

	*reply = NULL;

	recbuf = malloc(SVS_MAX_MSG);
	if (recbuf == NULL)
		err(EX_OSERR, "malloc");

	memset(&msg, 0, sizeof(msg));
	iov.iov_base = recbuf;
	iov.iov_len = SVS_MAX_MSG;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	rec_bytes = recvmsg(s, &msg, 0);

	if (rec_bytes == -1)
		err(EX_OSERR, "recvmsg");

	if (msg.msg_flags & MSG_TRUNC)
		errx(EX_DATAERR, "Response exceeds max message size.");

	if (rec_bytes == 0)
		errx(EX_DATAERR, "Received empty response message.");

	if ((size_t)rec_bytes < sizeof(*response))
		errx(EX_DATAERR, "Incomplete response header.");

	memcpy(response, recbuf, sizeof(*response));

	if (response->version != SVS_PROTO_VER)
		errx(EX_DATAERR, "Response uses incorrect protocol version.");

	if (response->length > SVS_MAX_MSG - sizeof(*response))
		errx(EX_DATAERR, "Invalid response length.");

	if ((size_t)rec_bytes != sizeof(*response) + response->length)
		errx(EX_DATAERR, "Invalid response length.");

	if (recbuf[sizeof(*response) + response->length -1] != '\0')
		errx(EX_DATAERR, "Response from fscd is not NUL terminated.");

	*reply = malloc(response->length + 1);
	if (*reply == NULL)
		err(EX_OSERR, "malloc");

	memcpy(*reply, recbuf + sizeof(*response), response->length);
	(*reply)[response->length] = '\0';

	free(recbuf);
	return (ssize_t)response->length;
}
