# freebsd-fsc

Free Services Control (now called FreeBSD Services Control) is a native BSD supervisor that works on FreeBSD and allegedly on other BSDs as well. It's FreeBSD services control now. This repository stores the code and documentation for ports and individual testing.

Being native to BSD, fsc will register a service with kqueue and react to push notifications. This reduces the need to use a pull mechanism for monitoring. Usage is simple, add a service using fscadm and fscd will react to state changes that cause the service to exit. Log data about service state is written to the /var/log/messages file for viewing.

Reasons to use:

o kqueue() support provides push rather than pulling the applications, reducing overhead;

o Integration with FreeBSD's rc and service utilities do not require much overhead for configuration;

o Other applications may be too bloated or too configuration heavy for some reasons.

Reasons to not use:

o You have something better that provides, say, web dashboard and multiple server monitoring, beyond the scope of fscd.

o You're using a non-BSD operating system.


FSC was an idea I had ages ago to implement a similar mechanism to Sun's (now Oracle's) FMRI inside of FreeBSD. The plan, then, was to potentially replace init and the rc system that would also monitor the health of services and interpret errors to provide informative feedback on issues based on the environment.

At the time, many developers wanted to work with libdispatch and dispatchd and see it in the tree. If memory serves correct, there was even a summer of code project to perform the work. So I turned this into a native supervisor in hopes it can help others as it had me.
