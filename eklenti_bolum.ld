/*
 * eklenti_bolum.ld — Kullanıcı Alanı ELF Özel Bölüm Ekleme Betiği
 * Yazar: expo
 *
 * Varsayılan sistem linker betiğini tamamen değiştirmeden, INSERT AFTER .rodata
 * direktifiyle .komut_tablosu adlı özel bölümü ve başlangıç/bitiş sınır sembollerini
 * ikili dosyaya enjekte eder.
 */

SECTIONS
{
    .komut_tablosu : ALIGN(8)
    {
        PROVIDE(__start_komut_tablosu = .);
        KEEP(*(.komut_tablosu));
        PROVIDE(__stop_komut_tablosu = .);
    }
}
INSERT AFTER .rodata;
