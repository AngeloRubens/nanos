#include <runtime.h>
#include <page.h>
#include <uefi.h>

void uefi_arch_setup(heap general, heap aligned, uefi_arch_options options)
{
    options->load_to_physical = true;
}

void uefi_start_kernel(void *image_handle, efi_system_table system_table, buffer kern_elf,
                       void *kern_entry)
{
    struct uefi_boot_params boot_params = {0};
    for (int i = 0; i < system_table->number_of_table_entries; i++) {
        efi_configuration_table table = &system_table->configuration_table[i];
        if (!runtime_memcmp(&table->guid, &uefi_acpi20_table, sizeof(table->guid))) {
            boot_params.acpi_rsdp = u64_from_pointer(table->table);
        } else if (!runtime_memcmp(&table->guid, &uefi_smbios_table, sizeof(table->guid))) {
            boot_params.smbios = u64_from_pointer(table->table);
        }
    }
    boot_params.efi_rt_svc = system_table->runtime_services;
    {
        u64 midr, pfr0, pfr1, mmfr0, isar0, cur_el, sctlr, gic;
        asm volatile ("mrs %0, MIDR_EL1" : "=r"(midr));
        asm volatile ("mrs %0, ID_AA64PFR0_EL1" : "=r"(pfr0));
        asm volatile ("mrs %0, ID_AA64PFR1_EL1" : "=r"(pfr1));
        asm volatile ("mrs %0, ID_AA64MMFR0_EL1" : "=r"(mmfr0));
        asm volatile ("mrs %0, ID_AA64ISAR0_EL1" : "=r"(isar0));
        asm volatile ("mrs %0, CurrentEL" : "=r"(cur_el));
        asm volatile ("mrs %0, SCTLR_EL1" : "=r"(sctlr));
        asm volatile ("mrs %0, S3_0_C12_C12_5" : "=r"(gic)); /* ICC_SRE_EL1 */
        rprintf("N4A midr %lx pfr0 %lx pfr1 %lx mmfr0 %lx isar0 %lx\n", midr, pfr0, pfr1, mmfr0, isar0);
        rprintf("N4A el %lx sctlr %lx icc_sre %lx rsdp %lx smbios %lx kern_entry %p\n", cur_el, sctlr, gic,
                boot_params.acpi_rsdp, boot_params.smbios, kern_entry);
        /* walk RSDP -> XSDT and print table signatures */
        u8 *rsdp = pointer_from_u64(boot_params.acpi_rsdp);
        if (rsdp) {
            u64 xsdt = *(u64 *)(rsdp + 24);
            u8 *x = pointer_from_u64(xsdt);
            u32 len = *(u32 *)(x + 4);
            for (u32 o = 36; o + 8 <= len; o += 8) {
                u8 *t = pointer_from_u64(*(u64 *)(x + o));
                rprintf("N4A acpi %c%c%c%c at %p len %d\n", t[0], t[1], t[2], t[3], t, *(u32 *)(t + 4));
                if (t[0] == 'S' && t[1] == 'P' && t[2] == 'C' && t[3] == 'R')
                    rprintf("N4A SPCR iftype %d addrspace %d addr %lx\n", t[36], t[40], *(u64 *)(t + 44));
                if (t[0] == 'G' && t[1] == 'T' && t[2] == 'D' && t[3] == 'T')
                    rprintf("N4A GTDT first words %x %x\n", *(u32 *)(t + 36), *(u32 *)(t + 40));
                if (t[0] == 'A' && t[1] == 'P' && t[2] == 'I' && t[3] == 'C') {
                    u32 l = *(u32 *)(t + 4);
                    for (u32 q = 44; q + 2 <= l; ) {
                        u8 ty = t[q], ln = t[q + 1];
                        if (!ln) break;
                        rprintf("N4A madt type %d len %d", ty, ln);
                        if (ty == 0xb || ty == 0xc || ty == 0xd || ty == 0xe)
                            rprintf(" v %lx %lx", *(u64 *)(t + q + 8), *(u64 *)(t + q + 16));
                        rprintf("\n");
                        q += ln;
                    }
                }
            }
        }
    }
    uefi_exit_bs(&boot_params.mem_map);

    /* disable MMU */
    u64 sctlr = 0;
    asm volatile ("msr SCTLR_EL1, %0;"
                  "isb":: "r" (sctlr));

    void (*start)(u64 x0, u64 x1) = kern_entry;
    start(0, u64_from_pointer(&boot_params));
}

physical map_with_complete(u64 v, physical p, u64 length, pageflags flags, status_handler complete)
{
    /* Mapping is not needed, since the MMU is disabled before starting the kernel. */
    if (complete)
        apply(complete, STATUS_OK);
    return p;
}
