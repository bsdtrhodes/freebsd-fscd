#
# $Id: Makefile 2063 2013-06-03 14:03:41Z bsdtrhodes $
#

PROG=	fscd
SRCS=	helpers.c fscd.c reaper.c query.c
MAN=	fscd.conf.5 fsc_protocol.7 fscd.8
CONF=	fscd.conf

DPADD+=	${LIBKVM}
LDADD+=	-lkvm -lpthread -lutil -ljail

WARNS?=	4

install:
	install -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} fscd /usr/local/sbin/
	install -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} fscd.conf.5 /usr/share/man/man5/
	install -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} fsc_protocol.7 /usr/share/man/man7/
	install -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} fscd.8 /usr/local/man/man8/
	install -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} fscd.conf /usr/local/etc/fscd.conf.sample

.include <bsd.prog.mk>
