/* Small native probe of the same guard used by the PostgreSQL child. */
#include "../../src/parent_death.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int
main(int argc, char **argv)
{
    pid_t parent, child;
    char byte;
    int gate[2];
    if (argc != 2)
        return 2;
    setbuf(stdout, NULL);
    if (strcmp(argv[1], "hold") == 0)
    {
        puts("ready");
        for (;;)
            pause();
    }
    if (pipe(gate) != 0)
        return 3;
    parent = getpid();
    child = fork();
    if (child < 0)
        return 3;
    if (child > 0)
    {
        close(gate[0]);
        printf("%ld\n", (long) child);
        if (write(gate[1], "x", 1) != 1)
            return 4;
        close(gate[1]);
        for (;;)
            pause();
    }
    close(gate[1]);
    if (read(gate[0], &byte, 1) != 1)
        return 4;
    close(gate[0]);
    if (strcmp(argv[1], "race") == 0)
    {
        /* Confirm startup completed before the controller kills our parent. */
        puts("gate_ready");
        if (read(0, &byte, 1) != 1)
            return 4;
    }
    if (pg_iroh_arm_parent_death(parent) != 0)
    {
        puts("rejected");
        return 125;
    }
    if (strcmp(argv[1], "exec") == 0)
    {
        execl(argv[0], argv[0], "hold", (char *) NULL);
        return 127;
    }
    puts("ready");
    for (;;)
        pause();
}
