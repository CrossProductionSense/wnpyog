// free signals: https://194-242-56-10.sslip.io/m/gh
#ifndef TRACE_AGENT_PRELOAD_INTERNAL_H
#define TRACE_AGENT_PRELOAD_INTERNAL_H

void trace_preload_configure_vm(VMInstanceRef vm);
void trace_preload_flush_writer(void);

int qbdipreload_on_start(void *main);
int qbdipreload_on_main(int argc, char **argv);
int qbdipreload_on_exit(int status);

#endif
