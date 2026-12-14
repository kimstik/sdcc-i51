# Superseded-rule checks; sourced by check.sh with --obsolete.
# Compile with both peep_mcs51.def and peep_mcs51_obsolete.def first.
check test_1012d_dpl_write        KEEP "1012d: save modifies DPTR" '<rule 1012d '
check test_1012_expression_tail KEEP "1012: unsupported address expression" '<rule 1012'
check test_1012g_reg               FIRE "1012g: register load between stores"         '<rule 1012g '
check test_1012g_volatile          FIRE "1012g: volatile target, same accesses"       '<rule 1012g '
check test_1012g_dpl               KEEP "1012g: load writes DPL"                      '<rule 1012g '
check test_1012g_direct            KEEP "1012g: direct destination may be DPL"        '<rule 1012g '
check test_1012g_psw               KEEP "1012g: bank switch"                          '<rule 1012g '
check test_1012g_offset            KEEP "1012g: offset is not one"                    '<rule 1012g '
check test_1012g_label             KEEP "1012g: alternate entry"                      '<rule 1012g '
