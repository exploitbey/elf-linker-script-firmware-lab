#!/usr/bin/env python3
"""
elf_segment_denetci.py — Sıfır Bağımlılıklı Ham ELF64 Segment ve Bölüm Denetçisi
Yazar: expo

Harici bir araç (readelf/objdump) çağırmadan ELF64 başlığını, Program Header (PT_LOAD)
tablosunu ve Section Header tablosunu doğrudan Little-Endian bayt düzeyinde ayrıştırır.

Tespit edilen anomaliler:
  - [KRİTİK] RWX_SEGMENT                : W^X ihlali (PF_R | PF_W | PF_X aynı segmentte)
  - [KRİTİK] CALISTIRILABILIR_OZEL_BOLUM: Standart dışı bölümde SHF_EXECINSTR bayrağı
  - [YÜKSEK] VMA_LMA_AYRIMI             : PT_LOAD segmentinde VirtAddr (VMA) != PhysAddr (LMA)
  - [YÜKSEK] STANDART_DISI_BOLUM        : Linux x86_64 ABI dışı özel ELF bölümü
  - [YÜKSEK] BOLUM_BASLIGI_SILINMIS     : Section Header tablosu (e_shnum == 0) kaldırılmış

Kullanım:
    python3 elf_segment_denetci.py <elf_dosyasi> [--json]
"""

import argparse
import json
import struct
import sys
from pathlib import Path

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1

PT_LOAD = 1
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

ELF_TURLERI = {
    0: "ET_NONE (Tanımsız)",
    1: "ET_REL (Yeniden Konumlandırılabilir)",
    2: "ET_EXEC (Sabit Çalıştırılabilir)",
    3: "ET_DYN (PIE / Paylaşımlı Nesne)",
    4: "ET_CORE (Core Dump)",
}

# Standart Debian / GNU Toolchain Linux x86_64 ELF bölüm beyaz listesi
STANDART_BOLUMLER = {
    "",
    ".interp",
    ".note.gnu.property",
    ".note.gnu.build-id",
    ".note.ABI-tag",
    ".note.package",
    ".gnu.hash",
    ".hash",
    ".dynsym",
    ".dynstr",
    ".gnu.version",
    ".gnu.version_r",
    ".gnu.version_d",
    ".rela.dyn",
    ".rela.plt",
    ".relr.dyn",
    ".init",
    ".plt",
    ".plt.got",
    ".plt.sec",
    ".text",
    ".fini",
    ".rodata",
    ".eh_frame_hdr",
    ".eh_frame",
    ".sframe",
    ".gcc_except_table",
    ".init_array",
    ".fini_array",
    ".preinit_array",
    ".ctors",
    ".dtors",
    ".jcr",
    ".data.rel.ro",
    ".dynamic",
    ".got",
    ".got.plt",
    ".data",
    ".tdata",
    ".tbss",
    ".bss",
    ".comment",
    ".shstrtab",
    ".strtab",
    ".symtab",
    ".gnu_debuglink",
    ".gnu_debugaltlink",
    ".gnu.build.attributes",
}


def aralik_guvenli_mi(ofset: int, boyut: int, toplam: int) -> bool:
    return ofset >= 0 and boyut >= 0 and ofset <= toplam and boyut <= (toplam - ofset)


def bayrak_metni(p_flags: int) -> str:
    return (
        ("R" if p_flags & PF_R else "-")
        + ("W" if p_flags & PF_W else "-")
        + ("X" if p_flags & PF_X else "-")
    )


def cstr_oku(tablo: bytes, ofset: int) -> str:
    if ofset >= len(tablo):
        return "<OUT_OF_RANGE>"
    bitis = tablo.find(b"\x00", ofset)
    if bitis < 0:
        bitis = len(tablo)
    return tablo[ofset:bitis].decode("utf-8", errors="replace")


def elf_denetle(dosya_yolu: Path) -> dict:
    veri = dosya_yolu.read_bytes()
    toplam_boyut = len(veri)

    if toplam_boyut < 64 or veri[:4] != ELF_MAGIC:
        raise ValueError("Geçerli bir ELF dosyası değil (sihirli bayt 7F 45 4C 46 bulunamadı).")

    ei_class = veri[4]
    ei_data = veri[5]
    if ei_class != ELFCLASS64 or ei_data != ELFDATA2LSB:
        raise ValueError("Yalnızca 64-bit Little-Endian ELF64 dosyaları desteklenir.")

    # Elf64_Ehdr (64 bayt)
    (
        e_type,
        e_machine,
        e_version,
        e_entry,
        e_phoff,
        e_shoff,
        e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", veri, 16)

    if e_ehsize < 64:
        raise ValueError(f"Geçersiz ELF başlık boyutu: {e_ehsize}")

    segmentler: list[dict] = []
    bulgular: list[dict] = []

    # Program Header Tablosu (PT_LOAD segment analizi)
    if e_phnum > 0:
        if e_phentsize < 56 or not aralik_guvenli_mi(e_phoff, e_phnum * e_phentsize, toplam_boyut):
            raise ValueError("Program Header tablosu dosya sınırlarını aşıyor (bozuk ELF).")

        for i in range(e_phnum):
            konum = e_phoff + i * e_phentsize
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
                struct.unpack_from("<IIQQQQQQ", veri, konum)
            )
            if p_type != PT_LOAD:
                continue

            bayrak = bayrak_metni(p_flags)
            segmentler.append(
                {
                    "indeks": i,
                    "offset": f"0x{p_offset:08x}",
                    "vma": f"0x{p_vaddr:08x}",
                    "lma": f"0x{p_paddr:08x}",
                    "filesz": f"0x{p_filesz:x}",
                    "memsz": f"0x{p_memsz:x}",
                    "bayrak": bayrak,
                    "hizalama": f"0x{p_align:x}",
                }
            )

            if p_vaddr != p_paddr:
                bulgular.append(
                    {
                        "seviye": "YÜKSEK",
                        "kod": "VMA_LMA_AYRIMI",
                        "detay": (
                            f"PT_LOAD #{i} segmentinde VirtAddr (VMA=0x{p_vaddr:08x}) ile "
                            f"PhysAddr (LMA=0x{p_paddr:08x}) farklı (bare-metal / AT> yerleşimi)."
                        ),
                    }
                )

            if (p_flags & (PF_R | PF_W | PF_X)) == (PF_R | PF_W | PF_X):
                bulgular.append(
                    {
                        "seviye": "KRİTİK",
                        "kod": "RWX_SEGMENT",
                        "detay": f"PT_LOAD #{i} (0x{p_vaddr:08x}) RWX izinlerine sahip (W^X ihlali!).",
                    }
                )

    # Section Header Tablosu (Özel bölüm analizi)
    bolumler: list[dict] = []
    if e_shnum == 0 or e_shoff == 0:
        bulgular.append(
            {
                "seviye": "YÜKSEK",
                "kod": "BOLUM_BASLIGI_SILINMIS",
                "detay": "Section Header tablosu silinmiş (e_shnum=0; sstrip/packer göstergesi).",
            }
        )
    else:
        if e_shentsize < 64 or not aralik_guvenli_mi(e_shoff, e_shnum * e_shentsize, toplam_boyut):
            raise ValueError("Section Header tablosu dosya sınırlarını aşıyor (bozuk ELF).")

        shstrtab = b""
        if e_shstrndx < e_shnum:
            str_konum = e_shoff + e_shstrndx * e_shentsize
            _, _, _, _, str_off, str_size, _, _, _, _ = struct.unpack_from("<IIQQQQIIQQ", veri, str_konum)
            if aralik_guvenli_mi(str_off, str_size, toplam_boyut):
                shstrtab = veri[str_off : str_off + str_size]

        for j in range(e_shnum):
            konum = e_shoff + j * e_shentsize
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, _, _, _, _ = (
                struct.unpack_from("<IIQQQQIIQQ", veri, konum)
            )
            ad = cstr_oku(shstrtab, sh_name)
            bolumler.append(
                {
                    "ad": ad,
                    "vma": f"0x{sh_addr:08x}",
                    "boyut": sh_size,
                    "calistirilabilir": bool(sh_flags & SHF_EXECINSTR),
                }
            )

            standart_mi = ad in STANDART_BOLUMLER or ad.startswith((".debug", ".rela.", ".rel."))
            if not standart_mi:
                if sh_flags & SHF_EXECINSTR:
                    bulgular.append(
                        {
                            "seviye": "KRİTİK",
                            "kod": "CALISTIRILABILIR_OZEL_BOLUM",
                            "detay": (
                                f"Standart dışı '{ad}' bölümü çalıştırılabilir (SHF_EXECINSTR) "
                                f"olarak işaretli (VMA=0x{sh_addr:08x}, {sh_size} bayt)."
                            ),
                        }
                    )
                else:
                    bulgular.append(
                        {
                            "seviye": "YÜKSEK",
                            "kod": "STANDART_DISI_BOLUM",
                            "detay": (
                                f"ABI dışı özel bölüm tespit edildi: '{ad}' "
                                f"(VMA=0x{sh_addr:08x}, ofset=0x{sh_offset:x}, {sh_size} bayt)."
                            ),
                        }
                    )

    return {
        "dosya": str(dosya_yolu),
        "boyut": toplam_boyut,
        "tur": ELF_TURLERI.get(e_type, str(e_type)),
        "makine": e_machine,
        "giris_noktasi": f"0x{e_entry:08x}",
        "pt_load_sayisi": len(segmentler),
        "bolum_sayisi": len(bolumler),
        "segmentler": segmentler,
        "durum": "TEMİZ" if not bulgular else "ŞÜPHELİ",
        "bulgular": bulgular,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Sıfır Bağımlılıklı Ham ELF64 Segment ve Bölüm Denetçisi"
    )
    parser.add_argument("hedef", type=Path, help="İncelenecek ELF64 ikili dosyası")
    parser.add_argument("--json", action="store_true", help="Çıktıyı JSON biçiminde ver")
    args = parser.parse_args()

    if not args.hedef.is_file():
        print(f"[-] Dosya bulunamadı: {args.hedef}", file=sys.stderr)
        return 1

    try:
        rapor = elf_denetle(args.hedef)
    except (OSError, ValueError, struct.error) as hata:
        print(f"[-] ELF ayrıştırma hatası: {hata}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(rapor, ensure_ascii=False, indent=2))
    else:
        print("=" * 84)
        print(f"BLUE TEAM / DFIR — HAM ELF64 SEGMENT DENETİMİ: {Path(rapor['dosya']).name}")
        print("=" * 84)
        print(f"[*] Dosya Boyutu / Tür  : {rapor['boyut']} bayt | {rapor['tur']}")
        print(f"[*] Giriş Noktası (EP)  : {rapor['giris_noktasi']} | PT_LOAD: {rapor['pt_load_sayisi']} | Bölüm: {rapor['bolum_sayisi']}")
        print("-" * 84)
        print(f"{'No':<4} {'Offset':<12} {'VMA (VirtAddr)':<16} {'LMA (PhysAddr)':<16} {'FileSz':<9} {'MemSz':<9} {'Flg':<5} {'Align'}")
        for s in rapor["segmentler"]:
            print(
                f"{s['indeks']:<4} {s['offset']:<12} {s['vma']:<16} {s['lma']:<16} "
                f"{s['filesz']:<9} {s['memsz']:<9} {s['bayrak']:<5} {s['hizalama']}"
            )
        print("-" * 84)
        print(f"[*] Durum: {rapor['durum']} | Toplam Bulgu: {len(rapor['bulgular'])}")
        for b in rapor["bulgular"]:
            print(f"  [!] [{b['seviye']}] {b['kod']}: {b['detay']}")
        if not rapor["bulgular"]:
            print("  [+] VMA/LMA ayrımı, RWX segment veya standart dışı ELF bölümü tespit edilmedi.")
        print("=" * 84)

    return 2 if rapor["bulgular"] else 0


if __name__ == "__main__":
    sys.exit(main())
