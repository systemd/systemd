/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "chid.h"
#include "edid.h"
#include "efi-string.h"
#include "smbios.h"
#include "tests.h"

extern uint8_t hwids_section_data[];
extern size_t hwids_section_len;

static struct {
        const RawSmbiosInfo smbios_info;
        const char16_t *panel_id;
        uint32_t device_type;
} info[] = {
        {
                .smbios_info =  {
                        .manufacturer           = "First Vendor",
                        .product_name           = "Device 1",
                        .product_sku            = "KD01",
                        .family                 = "Laptop X",
                        .baseboard_product      = "FODM1",
                        .baseboard_manufacturer = "First ODM",
                },
                .panel_id = u"TST42",
                .device_type = DEVICE_TYPE_DEVICETREE,
        },
        {
                .smbios_info = {
                        .manufacturer           = "Second Vendor",
                        .product_name           = "Device 2",
                        .product_sku            = "KD02",
                        .family                 = "Laptop 2",
                        .baseboard_product      = "SODM2",
                        .baseboard_manufacturer = "Second ODM",
                },
                .device_type = DEVICE_TYPE_DEVICETREE,
        },
        {
                .smbios_info = {
                        .manufacturer           = "First Vendor",
                        .product_name           = "Device 3",
                        .product_sku            = "KD03",
                        .family                 = "Tablet Y",
                        .baseboard_product      = "FODM2",
                        .baseboard_manufacturer = "First ODM",
                },
                .device_type = DEVICE_TYPE_DEVICETREE,
        },
        {
                .smbios_info = {
                        .manufacturer           = "VMware, Inc.",
                        .product_name           = "VMware20,1",
                        .product_sku            = "0000000000000001",
                        .family                 = "VMware",
                        .baseboard_product      = "VBSA",
                        .baseboard_manufacturer = "VMware, Inc.",
                },
                .device_type = DEVICE_TYPE_UEFI_FW,
        },
        /* Multi-SoC chassis: SoC+EDID via SKU (ext4) beats SoC+EDID via Family+Product (ext3), SoC-only (ext6), and EDID-only (ext2). */
        {
                .smbios_info = {
                        .manufacturer           = "MultiSoC Vendor",
                        .product_name           = "Model X",
                        .product_sku            = "SKU100",
                        .family                 = "Shared Chassis",
                        .baseboard_product      = "BOARD1",
                        .baseboard_manufacturer = "Shared ODM",
                        .processor_part_number  = "46E",
                },
                .panel_id = u"TST01",
                .device_type = DEVICE_TYPE_DEVICETREE,
        },
        /* Multi-SoC chassis: same SoC with unknown panel falls back to SoC-only (ext6). */
        {
                .smbios_info = {
                        .manufacturer           = "MultiSoC Vendor",
                        .product_name           = "Model X",
                        .product_sku            = "SKU100",
                        .family                 = "Shared Chassis",
                        .baseboard_product      = "BOARD1",
                        .baseboard_manufacturer = "Shared ODM",
                        .processor_part_number  = " 046E ",
                },
                .panel_id = u"OTHER",
                .device_type = DEVICE_TYPE_DEVICETREE,
        },
        /* Multi-SoC chassis: different SoC with same panel TST01 picks SoC-only via SKU (ext6) over Family+Product+SoC (ext5) and EDID-only (ext2). */
        {
                .smbios_info = {
                        .manufacturer           = "MultiSoC Vendor",
                        .product_name           = "Model X",
                        .product_sku            = "SKU100",
                        .family                 = "Shared Chassis",
                        .baseboard_product      = "BOARD1",
                        .baseboard_manufacturer = "Shared ODM",
                        .processor_part_number  = "47A",
                },
                .panel_id = u"TST01",
                .device_type = DEVICE_TYPE_DEVICETREE,
        },
        /* Multi-SoC chassis: Family+Product+SoC+EDID (ext3) beats SoC-only via SKU (ext6) and Family+Product+SoC (ext5). */
        {
                .smbios_info = {
                        .manufacturer           = "MultiSoC Vendor",
                        .product_name           = "Model X",
                        .product_sku            = "SKU100",
                        .family                 = "Shared Chassis",
                        .baseboard_product      = "BOARD1",
                        .baseboard_manufacturer = "Shared ODM",
                        .processor_part_number  = "47A",
                },
                .panel_id = u"TST02",
                .device_type = DEVICE_TYPE_DEVICETREE,
        },
        /* Multi-SoC chassis without ProductSku: Family+Product+SoC (ext5) beats Baseboard+SoC (ext7). */
        {
                .smbios_info = {
                        .manufacturer           = "MultiSoC Vendor",
                        .product_name           = "Model X",
                        .family                 = "Shared Chassis",
                        .baseboard_product      = "BOARD1",
                        .baseboard_manufacturer = "Shared ODM",
                        .processor_part_number  = "446",
                },
                .device_type = DEVICE_TYPE_DEVICETREE,
        },
        /* Multi-SoC chassis without ProductSku or ext5 match: Baseboard+SoC (ext7) beats EDID-only (ext0). */
        {
                .smbios_info = {
                        .manufacturer           = "MultiSoC Vendor",
                        .product_name           = "Model Y",
                        .family                 = "Shared Chassis",
                        .baseboard_product      = "BOARD1",
                        .baseboard_manufacturer = "Shared ODM",
                        .processor_part_number  = "446",
                },
                .panel_id = u"TST03",
                .device_type = DEVICE_TYPE_DEVICETREE,
        },
};

static struct {
        const char *name;
        const char *compatible;
        const char *fwid;
} results[] = {
        { "Device 1", "test,device-1", NULL },
        { "Device 2", "test,device-2", NULL },
        { "Device 3", "test,device-3", NULL },
        { "Device 4", NULL, "test,vmware" },
        { "Device 5", "test,device-5-soc-a-oled", NULL },
        { "Device 8", "test,device-8-soc-a-generic", NULL },
        { "Device 6", "test,device-6-soc-b", NULL },
        { "Device 9", "test,device-9-soc-b-oled", NULL },
        { "Device 10", "test,device-10-soc-c-family", NULL },
        { "Device 7", "test,device-7-soc-c", NULL },
};

static RawSmbiosInfo current_info = {};

/* This is a dummy implementation for testing purposes */
void smbios_raw_info_get_cached(RawSmbiosInfo *ret_info) {
        assert(ret_info);
        *ret_info = current_info;
}

static const char16_t *current_panel = NULL;
EFI_STATUS edid_get_discovered_panel_id(char16_t **ret_panel) {
        assert(ret_panel);

        if (!current_panel)
                return EFI_UNSUPPORTED;

        *ret_panel = xstrdup16(current_panel);
        return EFI_SUCCESS;
}

TEST(chid_match) {
        for (size_t i = 0; i < ELEMENTSOF(info); i++) {
                current_info = info[i].smbios_info;
                current_panel = info[i].panel_id;
                const Device *dev = NULL;
                /* Match and check */
                ASSERT_EQ(chid_match(hwids_section_data, hwids_section_len, info[i].device_type, &dev), EFI_SUCCESS);
                ASSERT_NOT_NULL(dev);
                ASSERT_EQ(DEVICE_TYPE_FROM_DESCRIPTOR(dev->descriptor), info[i].device_type);
                ASSERT_STREQ(device_get_name(hwids_section_data, dev), results[i].name);
                ASSERT_STREQ(device_get_compatible(hwids_section_data, dev), results[i].compatible);
                ASSERT_STREQ(device_get_fwid(hwids_section_data, dev), results[i].fwid);
        }
}

static int intro(void) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        return EXIT_SUCCESS;
#else
        return log_tests_skipped("cannot run CHID calculation on big-endian machine");
#endif
}

DEFINE_TEST_MAIN_WITH_INTRO(LOG_INFO, intro);
