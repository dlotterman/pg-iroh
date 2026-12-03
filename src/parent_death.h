/* Post-fork helper lifetime guard; keep this free of PostgreSQL APIs. */
#ifndef PG_IROH_PARENT_DEATH_H
#define PG_IROH_PARENT_DEATH_H

#include <sys/types.h>
#include <signal.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/prctl.h>
#elif defined(__FreeBSD__)
#include <sys/procctl.h>
#else
#error "pg_iroh supervisor requires Linux or FreeBSD parent-death signals"
#endif

static int
pg_iroh_arm_parent_death(pid_t parent)
{
#if defined(__linux__)
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0)
        return -1;
#elif defined(__FreeBSD__)
    int signo = SIGKILL;
    if (procctl(P_PID, 0, PROC_PDEATHSIG_CTL, &signo) != 0)
        return -1;
#endif
    /* Registration is not retroactive: the parent may have died before it.
     * After registration, parent exit delivers unmaskable SIGKILL, including
     * across ordinary exec. Credential-changing exec is not supported. */
    return getppid() == parent ? 0 : -1;
}
#endif
