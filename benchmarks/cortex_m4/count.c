/* SPDX-License-Identifier: GPL-2.0-or-later */
/* QEMU plugin for the single-core MPS2 fixture. Count dynamic instructions,
 * including library calls, only between the two guest function entries. */
#include <qemu-plugin.h>
#include <stdio.h>
#include <stdlib.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

static uint64_t start_pc, stop_pc, instructions;
static bool running;

static void execute(unsigned cpu, void* address)
{
  (void)cpu;
  uintptr_t pc = (uintptr_t)address;
  if (pc == start_pc)
    running = true;
  if (pc == stop_pc && running) {
    running = false;
    fprintf(stderr, "instructions=%" PRIu64 "\n", instructions);
  }
  if (running)
    ++instructions;
}

static void translate(qemu_plugin_id_t id, struct qemu_plugin_tb* tb)
{
  (void)id;
  for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); ++i) {
    struct qemu_plugin_insn* insn = qemu_plugin_tb_get_insn(tb, i);
    uintptr_t pc = qemu_plugin_insn_vaddr(insn);
    qemu_plugin_register_vcpu_insn_exec_cb(insn, execute, QEMU_PLUGIN_CB_NO_REGS, (void*)pc);
  }
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t* info, int argc,
                                           char** argv)
{
  (void)info;
  if (argc != 2)
    return -1;
  start_pc = strtoull(argv[0], NULL, 16);
  stop_pc = strtoull(argv[1], NULL, 16);
  qemu_plugin_register_vcpu_tb_trans_cb(id, translate);
  return 0;
}
