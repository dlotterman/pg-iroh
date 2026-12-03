#include "postgres.h"
#include "fmgr.h"
#include "storage/proc.h"
#include "utils/builtins.h"
#include "utils/wait_event.h"
PG_MODULE_MAGIC;
PG_FUNCTION_INFO_V1(test_worker_wait);
Datum test_worker_wait(PG_FUNCTION_ARGS)
{
    PGPROC *proc = NULL;
    uint32 i;
    int pid = PG_GETARG_INT32(0);
    uint32 event;
    const char *name;
    /* SHMEM-only workers have a PGPROC but are not in the transaction ProcArray.
     * Test-only, superuser-created function; inspect the bounded process slots. */
    for (i = 0; i < ProcGlobal->allProcCount; i++)
        if (ProcGlobal->allProcs[i].pid == pid)
        {
            proc = &ProcGlobal->allProcs[i];
            break;
        }
    if (!proc) PG_RETURN_NULL();
    event = proc->wait_event_info;
    name = pgstat_get_wait_event(event);
    if (!name) PG_RETURN_NULL();
    PG_RETURN_TEXT_P(cstring_to_text(name));
}
