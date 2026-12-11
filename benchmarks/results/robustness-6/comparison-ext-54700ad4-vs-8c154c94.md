| outcome | before | after |
| --- | ---: | ---: |
| complete | 17 | 17 |
| failed_explicit | 115 | 115 |
| panic | 36 | 0 |
| partial | 539 | 575 |
| unsupported | 272 | 272 |
| total | 979 | 979 |

Files with a defect class outcome (crash, panic, oom, timeout, unbounded or bad output, silent failure, runner error) or a silent-problem check after: 0

### Outcome transitions

| before | after | files |
| --- | --- | ---: |
| complete | complete | 17 |
| failed_explicit | failed_explicit | 115 |
| panic | partial | 36 |
| partial | partial | 539 |
| unsupported | unsupported | 272 |

### Files whose outcome changed

| id | stratum | before | after | candidates | explicit state after |
| ---: | --- | --- | --- | ---: | --- |
| 2532 | b10-avr | panic | partial | 4 | image has no supported executable entry or function metadata seed |
| 2546 | b10-avr | panic | partial | 1 | image has no supported executable entry or function metadata seed |
| 2548 | b10-avr | panic | partial | 36 | control flow reaches bytes outside executable mappings |
| 2550 | b10-avr | panic | partial | 36 | control flow reaches bytes outside executable mappings |
| 2552 | b10-avr | panic | partial | 36 | control flow reaches bytes outside executable mappings |
| 2554 | b10-avr | panic | partial | 36 | control flow reaches bytes outside executable mappings |
| 2556 | b10-avr | panic | partial | 36 | control flow reaches bytes outside executable mappings |
| 2558 | b10-avr | panic | partial | 36 | control flow reaches bytes outside executable mappings |
| 2560 | b10-avr | panic | partial | 36 | control flow reaches bytes outside executable mappings |
| 2562 | b10-avr | panic | partial | 36 | control flow reaches bytes outside executable mappings |
| 2564 | b10-avr | panic | partial | 36 | control flow reaches bytes outside executable mappings |
| 2566 | b10-avr | panic | partial | 36 | control flow reaches bytes outside executable mappings |
| 2568 | b10-avr | panic | partial | 36 | control flow reaches bytes outside executable mappings |
| 2570 | b10-avr | panic | partial | 36 | control flow reaches bytes outside executable mappings |
| 2572 | b10-avr | panic | partial | 19 |  |
| 2574 | b10-avr | panic | partial | 19 |  |
| 2576 | b10-avr | panic | partial | 19 |  |
| 2578 | b10-avr | panic | partial | 19 |  |
| 2580 | b10-avr | panic | partial | 19 |  |
| 2582 | b10-avr | panic | partial | 19 |  |
| 2584 | b10-avr | panic | partial | 19 |  |
| 2586 | b10-avr | panic | partial | 19 |  |
| 2588 | b10-avr | panic | partial | 19 |  |
| 2590 | b10-avr | panic | partial | 19 |  |
| 2592 | b10-avr | panic | partial | 19 |  |
| 2594 | b10-avr | panic | partial | 19 |  |
| 2596 | b10-avr | panic | partial | 19 |  |
| 2598 | b10-avr | panic | partial | 19 |  |
| 2600 | b10-avr | panic | partial | 19 |  |
| 2602 | b10-avr | panic | partial | 19 |  |
| 2736 | b10-hostile | panic | partial | 3 | ELF symbol table skipped: reading linked ELF sections and symbol tables: Invalid ELF section header offset/size/alignment |
| 2739 | b10-hostile | panic | partial | 19 |  |
| 2740 | b10-hostile | panic | partial | 1 | image has no supported executable entry or function metadata seed |
| 2741 | b10-hostile | panic | partial | 19 |  |
| 2742 | b10-hostile | panic | partial | 19 |  |
| 2743 | b10-hostile | panic | partial | 19 |  |

### Relocatable objects

Function counts: zword's swept candidates (complete/partial) against the STT_FUNC symbols the object's symbol table defines (distinct section and offset; independent_counts.py). Distribution kernel modules keep only a few symbols, so most of their functions are found from code.

| id | file | outcome | candidates | complete | partial | failed | STT_FUNC floor | wall s | CPU s |
| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |

### Every input that was failed_explicit before

| id | stratum | after | explicit state after |
| ---: | --- | --- | --- |
| 2013 | b10-riscv | failed_explicit | invalid ELF program-header dimensions |
| 2014 | b10-riscv | failed_explicit | ELF program headers extend beyond the file |
| 2015 | b10-riscv | failed_explicit | ELF64 header is truncated |
| 2016 | b10-riscv | failed_explicit | ELF program headers extend beyond the file |
| 2017 | b10-riscv | failed_explicit | ELF64 header is truncated |
| 2018 | b10-riscv | failed_explicit | invalid ELF program-header dimensions |
| 2019 | b10-riscv | failed_explicit | ELF program headers extend beyond the file |
| 2020 | b10-riscv | failed_explicit | ELF program headers extend beyond the file |
| 2021 | b10-riscv | failed_explicit | ELF64 header is truncated |
| 2022 | b10-riscv | failed_explicit | ELF program headers extend beyond the file |
| 2732 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2733 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2734 | b10-hostile | failed_explicit | ELF LOAD segment 2 extends beyond the file |
| 2735 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2737 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2738 | b10-hostile | failed_explicit | ELF LOAD segment 1 extends beyond the file |
| 2747 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2749 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2756 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2757 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2758 | b10-hostile | failed_explicit | ELF LOAD segment 4 extends beyond the file |
| 2759 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2761 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2762 | b10-hostile | failed_explicit | ELF LOAD segment 2 extends beyond the file |
| 2771 | b10-hostile | failed_explicit | parsing executable image within metadata read budget: Invalid PE optional header size |
| 2773 | b10-hostile | failed_explicit | image segment extends beyond the file |
| 2774 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2775 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2776 | b10-hostile | failed_explicit | ELF LOAD segment 5 extends beyond the file |
| 2777 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2779 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2780 | b10-hostile | failed_explicit | ELF LOAD segment 2 extends beyond the file |
| 2792 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2793 | b10-hostile | failed_explicit | ELF LOAD segment 2 extends beyond the file |
| 2794 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2796 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2797 | b10-hostile | failed_explicit | ELF LOAD segment 1 extends beyond the file |
| 2803 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2804 | b10-hostile | failed_explicit | ELF LOAD segment 2 extends beyond the file |
| 2805 | b10-hostile | failed_explicit | ELF LOAD segment 3 extends beyond the file |
| 2806 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2808 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2809 | b10-hostile | failed_explicit | ELF LOAD segment 2 extends beyond the file |
| 2815 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2816 | b10-hostile | failed_explicit | ELF LOAD segment 1 extends beyond the file |
| 2817 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2819 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2820 | b10-hostile | failed_explicit | ELF LOAD segment 1 extends beyond the file |
| 2825 | b10-hostile | failed_explicit | ELF LOAD segment 1 extends beyond the file |
| 2826 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2827 | b10-hostile | failed_explicit | ELF LOAD segment 2 extends beyond the file |
| 2828 | b10-hostile | failed_explicit | ELF LOAD segment 3 extends beyond the file |
| 2829 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2831 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2832 | b10-hostile | failed_explicit | ELF LOAD segment 2 extends beyond the file |
| 2833 | b10-hostile | failed_explicit | ELF LOAD segment 2 file size exceeds its memory size |
| 2838 | b10-hostile | failed_explicit | ELF LOAD segment 4 file size exceeds its memory size |
| 2839 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2841 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2843 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2844 | b10-hostile | failed_explicit | ELF LOAD segment 0 extends beyond the file |
| 2848 | b10-hostile | failed_explicit | ELF LOAD segment 1 extends beyond the file |
| 2851 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2852 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2853 | b10-hostile | failed_explicit | ELF LOAD segment 0 extends beyond the file |
| 2854 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2856 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2857 | b10-hostile | failed_explicit | ELF LOAD segment 0 extends beyond the file |
| 2858 | b10-hostile | failed_explicit | ambiguous ELF executable LOAD mapping at 0x10012d70 |
| 2860 | b10-hostile | failed_explicit | ELF LOAD segment 0 extends beyond the file |
| 2864 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2865 | b10-hostile | failed_explicit | ELF LOAD segment 1 extends beyond the file |
| 2866 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2868 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2869 | b10-hostile | failed_explicit | ELF LOAD segment 0 extends beyond the file |
| 2871 | b10-hostile | failed_explicit | ELF LOAD segment 1 extends beyond the file |
| 2872 | b10-hostile | failed_explicit | ambiguous ELF executable LOAD mapping at 0x1c50 |
| 2875 | b10-hostile | failed_explicit | ELF LOAD segment 0 extends beyond the file |
| 2876 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2877 | b10-hostile | failed_explicit | ELF LOAD segment 2 extends beyond the file |
| 2878 | b10-hostile | failed_explicit | ELF LOAD segment 3 extends beyond the file |
| 2879 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2881 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2882 | b10-hostile | failed_explicit | ELF LOAD segment 2 extends beyond the file |
| 2888 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2890 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2892 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2893 | b10-hostile | failed_explicit | ELF LOAD segment 1 extends beyond the file |
| 2898 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2899 | b10-hostile | failed_explicit | ELF LOAD segment 2 extends beyond the file |
| 2900 | b10-hostile | failed_explicit | ELF LOAD segment 3 extends beyond the file |
| 2901 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2903 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2904 | b10-hostile | failed_explicit | ELF LOAD segment 2 extends beyond the file |
| 2912 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2914 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2924 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2926 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2932 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2933 | b10-hostile | failed_explicit | ELF LOAD segment 2 extends beyond the file |
| 2934 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2936 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2937 | b10-hostile | failed_explicit | ELF LOAD segment 1 extends beyond the file |
| 2941 | b10-hostile | failed_explicit | ELF LOAD segment 1 extends beyond the file |
| 2946 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2948 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2955 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2956 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2957 | b10-hostile | failed_explicit | ELF LOAD segment 1 extends beyond the file |
| 2958 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2960 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
| 2961 | b10-hostile | failed_explicit | ELF LOAD segment 0 extends beyond the file |
| 2962 | b10-hostile | failed_explicit | ELF LOAD segment 2 file size exceeds its memory size |
| 2970 | b10-hostile | failed_explicit | ELF extended program-header count is not supported yet |
| 2972 | b10-hostile | failed_explicit | ELF program headers extend beyond the file |
