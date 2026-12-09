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
 *
 */

/*
 * Helpers are here to make our lives easier in the main source file.
 */

#include <sys/cdefs.h>
#if defined(__FreeBSD__)
__FBSDID("$FreeBSD$");
#endif

/* Includes */
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#include "fscd.h"

/*
 * This useful little function just chooses whether to print
 * a value or a dash. A modern marvel.
 */
const char *
display_or_na(const char *value)
{
	if (value != NULL)
		return value;
	else
		return "N/A";
}

/*
 * Clean up a service, freeing memory and such.
 */
void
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
 * This handy dandy compare tries to avoid using strcmp() calls
 * if they are not needed. It checks the first character and
 * if they don't match, return -1. If they match, return 0.
 *
 * Insert "I am very smart" meme here ...
 */
int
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
int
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
 * Print an error message either to stdout or to syslog, depending on debug
 * being set.
 */
void
printlog(int priority, const char *logstr, ...)
{
	va_list tmplist;

	va_start(tmplist, logstr);

	vsyslog(priority, logstr, tmplist);

	va_end(tmplist);
	return;
}

/*
 * Sanitize client input...
 * All standard rc.d scripts use lower case. Some may
 * have numerals, some jails may have dashes or capitals,
 * etc. Try to work with realistic naming conventions while
 * avoiding bad input.
 */
int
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
