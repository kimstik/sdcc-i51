"""CoreMark 2K performance workload, two iterations timed externally, not a reportable score."""

import re


CORE = 'https://raw.githubusercontent.com/eembc/coremark/96a71e474305e2ba177bcc5427a46f5429582bc8/'
SOURCES = {
    'coremark.h': (CORE + 'coremark.h', '47c007642880608648eb69ff37b74c232440af1aae3e0e26deebb5db0a715497'),
    'core_main.c': (CORE + 'core_main.c', 'e2e217125801398631a3f9ff9d37c54b74117172fe266ca7dc5f7d51340a2365'),
    'core_list_join.c': (CORE + 'core_list_join.c', 'b45f6729eccd064f9b8c5b73e2f3edea174baaa6600ab62b6632860589d52c0c'),
    'core_matrix.c': (CORE + 'core_matrix.c', 'ecdff717b5a5c4907d221a606760e25499899cbf617582c05d40db71c91351e4'),
    'core_state.c': (CORE + 'core_state.c', 'f4b84bb0a3452c45a4daa664ab502bfdccbd31cb57d93e9ac490c60937717a4e'),
    'core_util.c': (CORE + 'core_util.c', '12844bc66b19597a0e028436c14cd40f8fda9bc022d9516d9f5d7f2354e34ad9'),
    'core_portme.h': (CORE + 'barebones/core_portme.h', '47a8007bb18187ab64141e5036c455186b532ec9a69d83da8e9e32ab40534fb0'),
    'core_portme.c': (CORE + 'barebones/core_portme.c', 'f0ff41a220bc4c116b236b4cb4628a152ccc3252632fdde483470eeb70a1b735'),
}
ITERATIONS = 2


PORT = """
CORE_TICKS get_time(void) { return 0; }
secs_ret time_in_secs(CORE_TICKS ticks) { return ticks; }
ee_u32 default_num_contexts = 1;

void portable_init(core_portable *p, int *argc, char *argv[])
{
    (void)argc;
    (void)argv;
    p->portable_id = 1;
}
"""

# Upstream checks the three kernel CRCs and data types in total_errors.
# Final CRC: upstream simple with uintptr_t for ee_ptr_int, GCC 12.2 x86-64,
# -DITERATIONS=2 -DPERFORMANCE_RUN=1, at both -O0 and -O2.
CHECK = """    return !total_errors && seedcrc == 0xe9f5 && results[0].execs == ALL_ALGORITHMS_MASK &&
           results[0].iterations == ITERATIONS && results[0].crc == 0x72be;
}
"""


def prepare(cache):
    files = {name: (cache / name).read_text(encoding='utf-8') for name in SOURCES}
    # Retain the barebones volatile seeds, __xdata buffer and callback ABI.
    # uCsim times the upstream start_time/stop_time pair. No board clock,
    # automatic calibration (ITERATIONS is nonzero), I/O or score report.
    # Use the SDCC align_mem example from barebones: addresses are in xdata.
    files['core_portme.h'] += """
#define ee_printf(...) ((void)0)
#undef align_mem
#define align_mem(x) ((void __xdata *)((((unsigned int)(void __xdata *)(x)) + 3u) & 0xfffcu))
"""
    port = files['core_portme.c']
    files['core_portme.c'] = port[:port.index('/* Porting : Timing functions')] + PORT
    main = files['core_main.c'].replace('MAIN_RETURN_TYPE\nMAIN_FUNC_NAME(void)', 'unsigned char bench(void)')
    files['core_main.c'] = main[:main.index('    /* and report results */')] + CHECK
    # SDCC spills into direct IRAM even in large model. Only move selected
    # frames to the 8052 stack; --stack-auto would also put results and the
    # state counters on it, and require a different runtime library.
    frame = (r'\b(?:core_init_\w+|core_state_transition|core_list_\w+|matrix_(?:sum|add_\w+|mul_\w+))'
             r'\((?:ee_u32|ee_u8|list_head)\b[^()]*\)(?=\s*[;{])')
    for name in ('coremark.h', 'core_matrix.c', 'core_list_join.c', 'core_state.c'):
        files[name] = re.sub(frame, r'\g<0> __COREMARK_REENTRANT', files[name])
    flags = ['-DMAIN_HAS_NOARGC=1', '-DHAS_FLOAT=0', f'-DITERATIONS={ITERATIONS}']
    return 'large', files, flags, ITERATIONS
