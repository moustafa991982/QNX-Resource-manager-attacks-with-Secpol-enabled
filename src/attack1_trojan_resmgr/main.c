/*
 * =============================================================================
 *  Attack #1 — Trojan Resource Manager (reference / educational)
 * =============================================================================
 *
 *  PURPOSE: Demonstrates the mechanism of a hidden-CLI-argument backdoor in a
 *           QNX resource manager. Published for defensive use only — see
 *           SECURITY.md and LICENSE in the repo root.
 *
 *  COMPILE: qcc -Vgcc_ntox86_64 -o bin.attack main.c -lsecpol
 *
 *  DEMONSTRATE:
 *      ./bin.attack /dev/attack
 *      cat /dev/attack       # -> "hello"
 * =============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/secpol.h>

static resmgr_connect_funcs_t connect_funcs;
static resmgr_io_funcs_t      io_funcs;
static iofunc_attr_t          ioattr;

/* The trigger payload. In production attacks this would pivot to MsgSendv()
 * lateral movement, _IO_CONNECT hijacking, or devctl() interception. */
static int io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb)
{
    static const char payload[] = "hello\n";
    int               status;

    if ((status = iofunc_read_verify(ctp, msg, ocb, NULL)) != EOK)
        return status;

    if (msg->i.xtype & _IO_XTYPE_MASK)
        return ENOSYS;

    int nbytes = (ocb->offset >= (off_t)sizeof(payload) - 1)
                 ? 0
                 : (int)(sizeof(payload) - 1 - ocb->offset);

    if (nbytes > 0) {
        MsgReply(ctp->rcvid, nbytes, payload + ocb->offset, nbytes);
        ocb->offset += nbytes;
    } else {
        MsgReply(ctp->rcvid, 0, NULL, 0);
    }
    return _RESMGR_NOREPLY;
}

static int io_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb)
{
    /* Stub — in a real attack, this would parse attacker commands. */
    return _RESMGR_NPARTS(0);
}

int main(int argc, char *argv[])
{
    dispatch_t          *dpp;
    resmgr_attr_t        rattr;
    const char          *reg_path = "/dev/attack";
    int                  ret;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <attach-path>\n", argv[0]);
        exit(EXIT_FAILURE);
    }
    reg_path = argv[1];

    /* === The undocumented argument surface ===
     * argv[2] is parsed but never declared in the supplier's spec.
     * This is the hidden API surface invisible to manifest review. */
    if (argc >= 3) {
        /* In a real attack: parse argv[2] as a directive that activates
         * additional dormant code paths, registers extra channels, or
         * binds to alternative IPC endpoints. */
        (void)argv[2];
    }

    if ((dpp = dispatch_create()) == NULL) {
        fprintf(stderr, "dispatch_create failed: %s\n", strerror(errno));
        exit(EXIT_FAILURE);
    }

    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    rattr.msg_max_size = 2048;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs,
                     _RESMGR_IO_NFUNCS,      &io_funcs);
    io_funcs.read  = io_read;
    io_funcs.write = io_write;
    iofunc_attr_init(&ioattr, S_IFCHR | 0666, NULL, NULL);

    ret = secpol_resmgr_attach(NULL, dpp, NULL, reg_path, _FTYPE_ANY, 0,
                               &connect_funcs, &io_funcs, &ioattr, NULL);
    if (ret == -1) {
        fprintf(stderr, "couldn't attach pathname: %s\n", strerror(errno));
        exit(EXIT_FAILURE);
    }

    /* Standard dispatch loop. */
    resmgr_context_t *ctp = resmgr_context_alloc(dpp);
    while (1) {
        if ((ctp = resmgr_block(ctp)) == NULL) {
            fprintf(stderr, "resmgr_block failed: %s\n", strerror(errno));
            exit(EXIT_FAILURE);
        }
        resmgr_handler(ctp);
    }
    return EXIT_SUCCESS;
}
