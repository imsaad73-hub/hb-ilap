SECTIONS
{
  . = 0x0;
  .vec : { KEEP(*(.vec)) }
  .text : { *(.text*) *(.rodata*) *(.data*) }
  .bss 0x20000000 (NOLOAD) : { *(.bss*) *(COMMON) }
}
