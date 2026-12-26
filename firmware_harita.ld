/*
 * firmware_harita.ld — Bare-Metal GNU ld Bağlayıcı Betiği (VMA vs LMA Gösterimi)
 * Yazar: expo
 *
 * Bu betik iki ayrı fiziksel bellek alanını (Harvard / gömülü bellek modeli) tanımlar:
 *   - ROM_FLASH  (rx)   : 0x00100000 (64 KB) — Kalıcı kod ve başlangıç verileri
 *   - SRAM_BELLEK (rw!x): 0x00200000 (32 KB) — Çalışma zamanı değişkenleri ve BSS
 *
 * .data bölümü:
 *   - VMA (Virtual Memory Address) -> SRAM_BELLEK (0x00200000)  [Çalışma anında erişilen adres]
 *   - LMA (Load Memory Address)    -> ROM_FLASH   (0x00100...) [Flash'ta saklanan kopya]
 */

ENTRY(baslangic_yukleyici)

MEMORY
{
    ROM_FLASH   (rx)   : ORIGIN = 0x00100000, LENGTH = 64K
    SRAM_BELLEK (rw!x) : ORIGIN = 0x00200000, LENGTH = 32K
}

PHDRS
{
    flash_seg PT_LOAD FLAGS(5); /* R E (Okunabilir + Çalıştırılabilir) */
    sram_seg  PT_LOAD FLAGS(6); /* RW  (Okunabilir + Yazılabilir)      */
    bss_seg   PT_LOAD FLAGS(6); /* RW  (NOLOAD — Flash'ta yer kaplamaz)*/
}

SECTIONS
{
    /* Çalıştırılabilir kod ve salt-okunur sabitler Flash içinde kalır */
    .text : ALIGN(8)
    {
        KEEP(*(.text.baslangic))
        *(.text*)
        *(.rodata*)
        . = ALIGN(8);
    } > ROM_FLASH :flash_seg

    /* Başlangıç değeri olan değişkenler: VMA=SRAM, LMA=FLASH (AT> ROM_FLASH) */
    .data : ALIGN(8)
    {
        _veri_vma_baslangic = .;
        *(.data*)
        . = ALIGN(8);
        _veri_vma_bitis = .;
    } > SRAM_BELLEK AT> ROM_FLASH :sram_seg

    /* Flash içindeki .data başlangıç adresi (LMA) — açılış yükleyicisi buradan kopyalar */
    _veri_lma_baslangic = LOADADDR(.data);

    /* Başlangıç değeri sıfır olan tamponlar Flash'ta yer kaplamaz (NOLOAD) */
    .bss (NOLOAD) : ALIGN(8)
    {
        _bss_baslangic = .;
        *(.bss*)
        *(COMMON)
        . = ALIGN(8);
        _bss_bitis = .;
    } > SRAM_BELLEK :bss_seg

    /DISCARD/ :
    {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
    }
}
