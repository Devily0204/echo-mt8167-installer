"""Verified LK build profiles and RAM-recovery symbol addresses."""
from __future__ import annotations

import hashlib

LK_PARTITION_SIZE = 0x180000
LK_PARTITION_OFFSETS = {"lk_a": 0x100000, "lk_b": 0x280000}
LK_MTK_MAGIC = 0x58881688

# Runtime globals in .bss. The 2021-04 through 2023-04 Crumpet/Doebrite builds
# share the same .bss layout; older builds (e.g. df24712-20210312_072713) may
# override shifted .bss addresses in their profile table.
_SHARED = {
    "command_buffer": 0x41E44700,
    "bulk_out_ep": 0x41E45EC8,
    "dpc_list": 0x41E45B28,
    "endpoint_clear": 0x41E45EA4,
    "boot_mode_flag": 0x41E3F2B4,
    "hook_runtime": 0x41E45200,
    "prolog_stub_runtime": 0x41E45060,
    "init_stub_runtime": 0x41E45080,
    "dtb_hook_runtime": 0x41E450A0,
    "boot_linux_hook_runtime": 0x41E450CA,
    "secondary_hook_runtime": 0x41E450E8,
    "kernel_workspace": 0x41E45330,
    "preloader_arg_ptr": 0x41E00020,
    "aux_global": 0x41E5504C,
}

# 6f7225e-20230407_002912 (Crumpet) and 0db8914-20221005_064411 share the exact
# same code/data layout; only build metadata strings and signature tails differ.
_STOCK_CRUMPET = {
    "loader_entry_thumb": 0x41E1D585,
    "patch_loader_entry": 0x41E1D584,
    "loader_resume_thumb": 0x41E1D695,
    "patch_return_true": 0x41E01C68,
    "patch_kernel_call": 0x41E1D278,
    "patch_delay_loop": 0x41E10E38,
    "patch_initializer_call": 0x41E1D69A,
    "patch_dtb_call": 0x41E1C3D2,
    "patch_secondary_call": 0x41E1C378,
    "patch_boot_linux_call": 0x41E1D4F6,
    "patch_slot_guard": 0x41E1C5C4,
    "patch_init_branch": 0x41E1D834,
    "initializer_thumb": 0x41E11A79,
    "after_initializer_thumb": 0x41E1D777,
    "core_boot_thumb": 0x41E1C241,
    "secondary_boot_thumb": 0x41E1C22D,
    "dpc_queue_thumb": 0x41E1B135,
    "cleanup_1_thumb": 0x41E142F9,
    "cleanup_2_thumb": 0x41E1BBF5,
    "cleanup_3_thumb": 0x41E12D1D,
    "cleanup_4_thumb": 0x41E1BE85,
    "memcpy_even": 0x41E20858,
    "get_devinfo_thumb": 0x41E2363D,
    "fdt_path_offset_thumb": 0x41E21217,
    "fdt_setprop_thumb": 0x41E215A9,
    "mmu_entry_arm": 0x41E1A29C,
    "mmu_tail_thumb": 0x41E1ADCF,
    "data_base": 0x41E38C98,
    "str_boot_a": 0x41E32AF1,
    "str_slot_a": 0x41E32AE5,
    "str_memory": 0x41E3019F,
    "str_reg": 0x41E300BA,
    "str_chosen": 0x41E33C38,
    "str_bootargs": 0x41E3419F,
    "fastboot_cmd_handler": 0x41E1E154,
}

# 24eb7bc-20220827_065252: one function near 0x41e21e shrank by 24 bytes, so
# get_devinfo and everything after it (.rodata/.data) shifted by -0x18.
_LK2_OVERRIDES = {
    "get_devinfo_thumb": 0x41E23625,
    "data_base": 0x41E38C80,
    "str_boot_a": 0x41E32AD9,
    "str_slot_a": 0x41E32ACD,
    "str_memory": 0x41E30187,
    "str_reg": 0x41E300A2,
    "str_chosen": 0x41E33C20,
    "str_bootargs": 0x41E34187,
}

# 8f885ae-20210414_064357: individual functions changed size, shifting code and
# rodata by varying amounts; every address below is matched in disassembly.
_LK1_OVERRIDES = {
    "loader_entry_thumb": 0x41E1D4D5,
    "patch_loader_entry": 0x41E1D4D4,
    "loader_resume_thumb": 0x41E1D5E5,
    "patch_return_true": 0x41E01C68,
    "patch_kernel_call": 0x41E1D1CC,
    "patch_delay_loop": 0x41E10E04,
    "patch_initializer_call": 0x41E1D5EA,
    "patch_dtb_call": 0x41E1C36A,
    "patch_secondary_call": 0x41E1C310,
    "patch_boot_linux_call": 0x41E1D446,
    "patch_slot_guard": 0x41E1C55C,
    "patch_init_branch": 0x41E1D784,
    "initializer_thumb": 0x41E11A15,
    "after_initializer_thumb": 0x41E1D6C7,
    "core_boot_thumb": 0x41E1C1D9,
    "secondary_boot_thumb": 0x41E1C1C5,
    "dpc_queue_thumb": 0x41E1B0CD,
    "cleanup_1_thumb": 0x41E14295,
    "cleanup_2_thumb": 0x41E1BB8D,
    "cleanup_3_thumb": 0x41E12CB9,
    "cleanup_4_thumb": 0x41E1BE1D,
    "memcpy_even": 0x41E207A8,
    "get_devinfo_thumb": 0x41E23575,
    "fdt_path_offset_thumb": 0x41E21167,
    "fdt_setprop_thumb": 0x41E214F9,
    "mmu_entry_arm": 0x41E1A234,
    "mmu_tail_thumb": 0x41E1AD67,
    "data_base": 0x41E38944,
    "str_boot_a": 0x41E32979,
    "str_slot_a": 0x41E3296D,
    "str_memory": 0x41E30027,
    "str_reg": 0x41E2FF42,
    "str_chosen": 0x41E33AD0,
    "str_bootargs": 0x41E33FF3,
    "fastboot_cmd_handler": 0x41E1E0A4,
}

# df24712-20210312_072713: older factory LK (includes hibboot/resume code),
# shifting code/rodata and moving the entire .bss section by +0x1000.
_LK0_OVERRIDES = {
    "command_buffer": 0x41E45700,
    "bulk_out_ep": 0x41E46EC8,
    "dpc_list": 0x41E46B28,
    "endpoint_clear": 0x41E46EA4,
    "boot_mode_flag": 0x41E402B4,
    "hook_runtime": 0x41E46200,
    "prolog_stub_runtime": 0x41E46060,
    "init_stub_runtime": 0x41E46080,
    "dtb_hook_runtime": 0x41E460A0,
    "boot_linux_hook_runtime": 0x41E460CA,
    "secondary_hook_runtime": 0x41E460E8,
    "kernel_workspace": 0x41E46330,
    "aux_global": 0x41E5604C,
    "loader_entry_thumb": 0x41E1D8D5,
    "patch_loader_entry": 0x41E1D8D4,
    "loader_resume_thumb": 0x41E1D9E5,
    "patch_return_true": 0x41E01C68,
    "patch_kernel_call": 0x41E1D598,
    "patch_delay_loop": 0x41E10E40,
    "patch_initializer_call": 0x41E1D9EA,
    "patch_dtb_call": 0x41E1C62A,
    "patch_secondary_call": 0x41E1C5D0,
    "patch_boot_linux_call": 0x41E1D846,
    "patch_slot_guard": 0x41E1C81C,
    "patch_init_branch": 0x41E1DB84,
    "initializer_thumb": 0x41E11A51,
    "after_initializer_thumb": 0x41E1DAC7,
    "core_boot_thumb": 0x41E1C499,
    "secondary_boot_thumb": 0x41E1C485,
    "dpc_queue_thumb": 0x41E1B38D,
    "cleanup_1_thumb": 0x41E14555,
    "cleanup_2_thumb": 0x41E1BE4D,
    "cleanup_3_thumb": 0x41E12F79,
    "cleanup_4_thumb": 0x41E1C0DD,
    "memcpy_even": 0x41E20BA8,
    "get_devinfo_thumb": 0x41E23975,
    "fdt_path_offset_thumb": 0x41E21567,
    "fdt_setprop_thumb": 0x41E218F9,
    "mmu_entry_arm": 0x41E1A4F4,
    "mmu_tail_thumb": 0x41E1B027,
    "data_base": 0x41E38DC0,
    "str_boot_a": 0x41E32D79,
    "str_slot_a": 0x41E32D6D,
    "str_memory": 0x41E30427,
    "str_reg": 0x41E30342,
    "str_chosen": 0x41E33EE0,
    "str_bootargs": 0x41E3448B,
    "fastboot_cmd_handler": 0x41E1E4A4,
}

# 674eac9-20190926_190455: 2019 factory LK; shares the _SHARED .bss layout,
# with shifted code/rodata/data_base matched in disassembly.
_LK_20190926_OVERRIDES = {
    "loader_entry_thumb": 0x41E1D7E5,
    "patch_loader_entry": 0x41E1D7E4,
    "loader_resume_thumb": 0x41E1D8F5,
    "patch_return_true": 0x41E01C54,
    "patch_kernel_call": 0x41E1D4AC,
    "patch_delay_loop": 0x41E10E14,
    "patch_initializer_call": 0x41E1D8FA,
    "patch_dtb_call": 0x41E1C54A,
    "patch_secondary_call": 0x41E1C4F0,
    "patch_boot_linux_call": 0x41E1D756,
    "patch_slot_guard": 0x41E1C73C,
    "patch_init_branch": 0x41E1DA94,
    "initializer_thumb": 0x41E119E1,
    "after_initializer_thumb": 0x41E1D9D7,
    "core_boot_thumb": 0x41E1C3B9,
    "secondary_boot_thumb": 0x41E1C3A5,
    "dpc_queue_thumb": 0x41E1B2AD,
    "cleanup_1_thumb": 0x41E14471,
    "cleanup_2_thumb": 0x41E1BD6D,
    "cleanup_3_thumb": 0x41E12E95,
    "cleanup_4_thumb": 0x41E1BFFD,
    "memcpy_even": 0x41E20A00,
    "get_devinfo_thumb": 0x41E237CD,
    "fdt_path_offset_thumb": 0x41E213BF,
    "fdt_setprop_thumb": 0x41E21751,
    "mmu_entry_arm": 0x41E1A414,
    "mmu_tail_thumb": 0x41E1AF47,
    "data_base": 0x41E38A84,
    "str_boot_a": 0x41E32A8D,
    "str_slot_a": 0x41E32A81,
    "str_memory": 0x41E3010B,
    "str_reg": 0x41E30026,
    "str_chosen": 0x41E33BE4,
    "str_bootargs": 0x41E3416A,
    "fastboot_cmd_handler": 0x41E1E3B4,
}


# 8680deb-20220401_063524: 2022-04-01 Crumpet LK; shares the _SHARED .bss
# layout, with shifted code/rodata/data_base matched in disassembly.
_LK_20220401_OVERRIDES = {
    "loader_entry_thumb": 0x41E1D535,
    "patch_loader_entry": 0x41E1D534,
    "loader_resume_thumb": 0x41E1D645,
    "patch_return_true": 0x41E01C60,
    "patch_kernel_call": 0x41E1D22C,
    "patch_delay_loop": 0x41E10E30,
    "patch_initializer_call": 0x41E1D64A,
    "patch_dtb_call": 0x41E1C3CA,
    "patch_secondary_call": 0x41E1C370,
    "patch_boot_linux_call": 0x41E1D4A6,
    "patch_slot_guard": 0x41E1C5BC,
    "patch_init_branch": 0x41E1D7E4,
    "initializer_thumb": 0x41E11A71,
    "after_initializer_thumb": 0x41E1D727,
    "core_boot_thumb": 0x41E1C239,
    "secondary_boot_thumb": 0x41E1C225,
    "dpc_queue_thumb": 0x41E1B12D,
    "cleanup_1_thumb": 0x41E142F1,
    "cleanup_2_thumb": 0x41E1BBED,
    "cleanup_3_thumb": 0x41E12D15,
    "cleanup_4_thumb": 0x41E1BE7D,
    "memcpy_even": 0x41E20808,
    "get_devinfo_thumb": 0x41E235D5,
    "fdt_path_offset_thumb": 0x41E211C7,
    "fdt_setprop_thumb": 0x41E21559,
    "mmu_entry_arm": 0x41E1A294,
    "mmu_tail_thumb": 0x41E1ADC7,
    "data_base": 0x41E38BF0,
    "str_boot_a": 0x41E32A89,
    "str_slot_a": 0x41E32A7D,
    "str_memory": 0x41E30137,
    "str_reg": 0x41E30052,
    "str_chosen": 0x41E33BE0,
    "str_bootargs": 0x41E34103,
    "fastboot_cmd_handler": 0x41E1E104,
}


# 8f1409d-20200425_062215: 2020-04-25 Crumpet LK; shares the _SHARED .bss
# layout, with shifted code/rodata/data_base matched in disassembly.
_LK_20200425_OVERRIDES = {
    "loader_entry_thumb": 0x41E1D7CD,
    "patch_loader_entry": 0x41E1D7CC,
    "loader_resume_thumb": 0x41E1D8DD,
    "patch_return_true": 0x41E01C54,
    "patch_kernel_call": 0x41E1D490,
    "patch_delay_loop": 0x41E10E14,
    "patch_initializer_call": 0x41E1D8E2,
    "patch_dtb_call": 0x41E1C522,
    "patch_secondary_call": 0x41E1C4C8,
    "patch_boot_linux_call": 0x41E1D73E,
    "patch_slot_guard": 0x41E1C714,
    "patch_init_branch": 0x41E1DA7C,
    "initializer_thumb": 0x41E119E1,
    "after_initializer_thumb": 0x41E1D9BF,
    "core_boot_thumb": 0x41E1C391,
    "secondary_boot_thumb": 0x41E1C37D,
    "dpc_queue_thumb": 0x41E1B285,
    "cleanup_1_thumb": 0x41E14471,
    "cleanup_2_thumb": 0x41E1BD45,
    "cleanup_3_thumb": 0x41E12E95,
    "cleanup_4_thumb": 0x41E1BFD5,
    "memcpy_even": 0x41E209E8,
    "get_devinfo_thumb": 0x41E237B5,
    "fdt_path_offset_thumb": 0x41E213A7,
    "fdt_setprop_thumb": 0x41E21739,
    "mmu_entry_arm": 0x41E1A3EC,
    "mmu_tail_thumb": 0x41E1AF1F,
    "data_base": 0x41E38A64,
    "str_boot_a": 0x41E32A45,
    "str_slot_a": 0x41E32A39,
    "str_memory": 0x41E300F3,
    "str_reg": 0x41E3000E,
    "str_chosen": 0x41E33B9C,
    "str_bootargs": 0x41E34147,
    "fastboot_cmd_handler": 0x41E1E39C,
}


# daaf8c4-20210730_062616: 2021-07-30 Crumpet LK; shares the _SHARED .bss
# layout, with shifted code/rodata/data_base matched in disassembly.
_LK_20210730_OVERRIDES = {
    "loader_entry_thumb": 0x41E1D50D,
    "patch_loader_entry": 0x41E1D50C,
    "loader_resume_thumb": 0x41E1D61D,
    "patch_return_true": 0x41E01C68,
    "patch_kernel_call": 0x41E1D204,
    "patch_delay_loop": 0x41E10E38,
    "patch_initializer_call": 0x41E1D622,
    "patch_dtb_call": 0x41E1C3A2,
    "patch_secondary_call": 0x41E1C348,
    "patch_boot_linux_call": 0x41E1D47E,
    "patch_slot_guard": 0x41E1C594,
    "patch_init_branch": 0x41E1D7BC,
    "initializer_thumb": 0x41E11A49,
    "after_initializer_thumb": 0x41E1D6FF,
    "core_boot_thumb": 0x41E1C211,
    "secondary_boot_thumb": 0x41E1C1FD,
    "dpc_queue_thumb": 0x41E1B105,
    "cleanup_1_thumb": 0x41E142C9,
    "cleanup_2_thumb": 0x41E1BBC5,
    "cleanup_3_thumb": 0x41E12CED,
    "cleanup_4_thumb": 0x41E1BE55,
    "memcpy_even": 0x41E207E0,
    "get_devinfo_thumb": 0x41E235AD,
    "fdt_path_offset_thumb": 0x41E2119F,
    "fdt_setprop_thumb": 0x41E21531,
    "mmu_entry_arm": 0x41E1A26C,
    "mmu_tail_thumb": 0x41E1AD9F,
    "data_base": 0x41E389B0,
    "str_boot_a": 0x41E329E1,
    "str_slot_a": 0x41E329D5,
    "str_memory": 0x41E3008F,
    "str_reg": 0x41E2FFAA,
    "str_chosen": 0x41E33B38,
    "str_bootargs": 0x41E3405B,
    "fastboot_cmd_handler": 0x41E1E0DC,
}


# 6c96518-20190627_213148: 2019-06-27 Crumpet factory LK; shares the _SHARED
# .bss layout, with shifted code/rodata/data_base matched in disassembly.
_LK_20190627_OVERRIDES = {
    "loader_entry_thumb": 0x41E1D84D,
    "patch_loader_entry": 0x41E1D84C,
    "loader_resume_thumb": 0x41E1D95D,
    "patch_return_true": 0x41E01C54,
    "patch_kernel_call": 0x41E1D514,
    "patch_delay_loop": 0x41E10E14,
    "patch_initializer_call": 0x41E1D962,
    "patch_dtb_call": 0x41E1C5B2,
    "patch_secondary_call": 0x41E1C558,
    "patch_boot_linux_call": 0x41E1D7BE,
    "patch_slot_guard": 0x41E1C7A4,
    "patch_init_branch": 0x41E1DAFC,
    "initializer_thumb": 0x41E119E1,
    "after_initializer_thumb": 0x41E1DA3F,
    "core_boot_thumb": 0x41E1C421,
    "secondary_boot_thumb": 0x41E1C40D,
    "dpc_queue_thumb": 0x41E1B315,
    "cleanup_1_thumb": 0x41E144D1,
    "cleanup_2_thumb": 0x41E1BDD5,
    "cleanup_3_thumb": 0x41E12EF5,
    "cleanup_4_thumb": 0x41E1C065,
    "memcpy_even": 0x41E20870,
    "get_devinfo_thumb": 0x41E2363D,
    "fdt_path_offset_thumb": 0x41E2122F,
    "fdt_setprop_thumb": 0x41E215C1,
    "mmu_entry_arm": 0x41E1A47C,
    "mmu_tail_thumb": 0x41E1AFAF,
    "data_base": 0x41E385D8,
    "str_boot_a": 0x41E328F5,
    "str_slot_a": 0x41E328E9,
    "str_memory": 0x41E2FF7F,
    "str_reg": 0x41E2FE9A,
    "str_chosen": 0x41E33A4C,
    "str_bootargs": 0x41E33FD2,
    "fastboot_cmd_handler": 0x41E1E41C,
}


class LKProfile:
    __slots__ = ("board", "build", "description", "body_size", "body_sha256", "symbols")

    def __init__(self, board, build, description, body_size, body_sha256, symbols):
        self.board = board
        self.build = build
        self.description = description
        self.body_size = body_size
        self.body_sha256 = body_sha256
        self.symbols = {**_SHARED, **symbols}

    def symbol(self, name):
        try:
            return self.symbols[name]
        except KeyError:
            raise KeyError(f"LK profile {self.build} has no symbol {name!r}") from None


def _profile(board, build, description, body_size, body_sha256, overrides=None):
    symbols = dict(_STOCK_CRUMPET)
    if overrides:
        symbols.update(overrides)
    return LKProfile(board, build, description, body_size, body_sha256, symbols)


CRUMPET_BUILDS = (
    "6f7225e-20230407_002912",
    "0db8914-20221005_064411",
    "24eb7bc-20220827_065252",
    "8680deb-20220401_063524",
    "daaf8c4-20210730_062616",
    "8f885ae-20210414_064357",
    "df24712-20210312_072713",
    "8f1409d-20200425_062215",
    "674eac9-20190926_190455",
    "6c96518-20190627_213148",
)
DOEBRITE_BUILDS = ("6f7225e-20230406_233331",)

PROFILES = {
    "6f7225e-20230407_002912": _profile(
        "crumpet", "6f7225e-20230407_002912", "Crumpet 2023-04-07 (NS6561-NS65751)",
        233532, "088639251451affc04b21b8491fe46b0e315c307d1fb4f14033aeee812be5b41"),
    "0db8914-20221005_064411": _profile(
        "crumpet", "0db8914-20221005_064411", "Crumpet 2022-10-05 (NS6559/4660)",
        233532, "9c92a5e25f0199cfb793bf89949986eeccb83cf1ba918c4ef660ae34bf7a318a"),
    "24eb7bc-20220827_065252": _profile(
        "crumpet", "24eb7bc-20220827_065252", "Crumpet 2022-08-27 (NS6555/4307)",
        233508, "a1c958ad856a44afa61c604862c6c1bd0032eac73c98cef3501c79e2c0b27dd3",
        _LK2_OVERRIDES),
    "8680deb-20220401_063524": _profile(
        "crumpet", "8680deb-20220401_063524", "Crumpet 2022-04-01",
        233364, "6c68c4c3deb2fce36ff1b2cba42e6da5f9dbe9e44ee49cdc01fcce4684f3f043",
        _LK_20220401_OVERRIDES),
    "daaf8c4-20210730_062616": _profile(
        "crumpet", "daaf8c4-20210730_062616", "Crumpet 2021-07-30",
        232788, "6643b88986320e693fd92b831c9195a1907033df5b2ceb55bfc2433288db21a0",
        _LK_20210730_OVERRIDES),
    "8f885ae-20210414_064357": _profile(
        "crumpet", "8f885ae-20210414_064357", "Crumpet 2021-04-14 (NS6548/3252)",
        232680, "01d3eb98502b483953bda99cef04ff0a81dd7c47442f60d3e66aa3a6c29d664a",
        _LK1_OVERRIDES),
    "df24712-20210312_072713": _profile(
        "crumpet", "df24712-20210312_072713", "Crumpet 2021-03-12 (factory)",
        233832, "be7ace2f9cda6686a91014c10a29339efa814dd81c434ec88e6519269c268bcd",
        _LK0_OVERRIDES),
    "8f1409d-20200425_062215": _profile(
        "crumpet", "8f1409d-20200425_062215", "Crumpet 2020-04-25",
        232968, "22eb850c4997f3e7d286d2c2ce68108fa7182d00a90b512a37a813b9c6c403e7",
        _LK_20200425_OVERRIDES),
    "674eac9-20190926_190455": _profile(
        "crumpet", "674eac9-20190926_190455", "Crumpet 2019-09-26 (factory)",
        233000, "d110cacfb693890e9e2f541f2f06724b534d3d1a3f004dd060a0d7a51d71dbe6",
        _LK_20190926_OVERRIDES),
    "6c96518-20190627_213148": _profile(
        "crumpet", "6c96518-20190627_213148", "Crumpet 2019-06-27 (factory)",
        231800, "d1d2b454605c83b426483f3888cba392c3e6d581be9495a304511df43d1144ba",
        _LK_20190627_OVERRIDES),
    "6f7225e-20230406_233331": _profile(
        "doebrite", "6f7225e-20230406_233331", "Doebrite 2023-04-06",
        233532, "0a78a3b4cdf525bdd7cf9b3cd0bb73a9a594d32ce89e8938702969c43e04142c"),
}
BOARD_PROFILES = {
    "crumpet": tuple(PROFILES[b] for b in CRUMPET_BUILDS),
    "doebrite": tuple(PROFILES[b] for b in DOEBRITE_BUILDS),
}
DEFAULT_BUILD = {
    "crumpet": CRUMPET_BUILDS[0],
    "doebrite": DOEBRITE_BUILDS[0],
}


def normalize_build(value):
    text = str(value or "").strip()
    if text.startswith("OKAY"):
        text = text[4:]
    return text.lower()


def profiles_for_board(board):
    if board not in BOARD_PROFILES:
        raise ValueError(f"Unsupported LK board: {board!r}")
    return BOARD_PROFILES[board]


def supported_builds(board):
    return tuple(profile.build for profile in profiles_for_board(board))


def default_profile(board):
    return get_profile(DEFAULT_BUILD[board], board)


def get_profile(build, board=None):
    normalized = normalize_build(build)
    profile = PROFILES.get(normalized)
    if profile is None:
        raise ValueError(f"Unsupported LK build: {build!r}")
    if board is not None and profile.board != board:
        raise ValueError(f"LK build {normalized!r} belongs to {profile.board}, not {board}")
    return profile


def all_loader_entry_thumbs():
    return frozenset(profile.symbol("loader_entry_thumb") for profile in PROFILES.values())


def find_profile_for_lk(image, board="crumpet", *, require_full_partition=True, expected_size=None):
    """Identify a qualified MTK-wrapped LK image, or return None.

    By default, requires an exact LK_PARTITION_SIZE (0x180000) partition read so
    truncated or oversized MTD reads can never pass qualification. When bad
    blocks were stripped from a verified full physical partition, callers may
    pass expected_size for exact logical-length enforcement.
    """
    if expected_size is not None:
        if len(image) != expected_size:
            return None
    elif require_full_partition and len(image) != LK_PARTITION_SIZE:
        return None
    if len(image) < 0x200:
        return None
    magic, body_size = (int.from_bytes(image[i:i + 4], "little") for i in (0, 4))
    if magic != LK_MTK_MAGIC or not (0x200 < body_size <= len(image) - 0x200):
        return None
    body_sha = hashlib.sha256(image[0x200:0x200 + body_size]).hexdigest()
    for profile in profiles_for_board(board):
        if profile.body_size == body_size and profile.body_sha256 == body_sha:
            return profile
    return None
