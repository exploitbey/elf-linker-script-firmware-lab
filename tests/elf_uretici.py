import struct
from pathlib import Path

ELFCLASS64 = 2
ELFDATA2LSB = 1
PT_LOAD = 1
PT_NOTE = 4
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4


def phdr(p_type=PT_LOAD, flags=PF_R, offset=0, vaddr=0, paddr=0, filesz=0, memsz=0, align=8):
    return struct.pack("<IIQQQQQQ", p_type, flags, offset, vaddr, paddr, filesz, memsz, align)


def shdr(name, tip=1, flags=0, addr=0, offset=0, size=0, link=0, info=0, align=1, entsize=0):
    return struct.pack("<IIQQQQIIQQ", name, tip, flags, addr, offset, size, link, info, align, entsize)


def bolum(ad="", flags=0, addr=0, boyut=0, tip=1, offset=0):
    return {"ad": ad, "flags": flags, "addr": addr, "boyut": boyut, "tip": tip, "offset": offset}


def elf64_kur(
    phdrler=(),
    bolumler=(),
    *,
    e_type=2,
    e_machine=62,
    e_entry=0x00100000,
    shstrtab_ekle=True,
    shstrndx=None,
    ilk_bolum_baglantisi=0,
):
    phdrler = list(phdrler)
    bolumler = list(bolumler)
    phoff = 64 if phdrler else 0

    ad_blobu = bytearray(b"\x00")
    ad_ofsetleri = []
    for b in bolumler:
        ad = b["ad"]
        if ad:
            ad_ofsetleri.append(len(ad_blobu))
            ad_blobu += ad.encode("utf-8") + b"\x00"
        else:
            ad_ofsetleri.append(0)

    if bolumler and shstrtab_ekle:
        shstr_ad_ofseti = len(ad_blobu)
        ad_blobu += b".shstrtab\x00"
    else:
        shstr_ad_ofseti = 0

    govde = bytearray(64)
    for p in phdrler:
        govde += p

    if not bolumler:
        shoff = 0
        shnum = 0
    else:
        ad_blobu_ofset = len(govde)
        govde += ad_blobu
        while len(govde) % 8:
            govde += b"\x00"
        shoff = len(govde)
        kayitlar = [shdr(0, tip=0, link=ilk_bolum_baglantisi)]
        for b, ad_ofseti in zip(bolumler, ad_ofsetleri):
            kayitlar.append(
                shdr(
                    ad_ofseti,
                    tip=b["tip"],
                    flags=b["flags"],
                    addr=b["addr"],
                    offset=b["offset"],
                    size=b["boyut"],
                )
            )
        if shstrtab_ekle:
            kayitlar.append(shdr(shstr_ad_ofseti, tip=3, offset=ad_blobu_ofset, size=len(ad_blobu)))
        shnum = len(kayitlar)
        for k in kayitlar:
            govde += k

    if shstrndx is not None:
        sec_shstrndx = shstrndx
    elif bolumler and shstrtab_ekle:
        sec_shstrndx = len(bolumler) + 1
    else:
        sec_shstrndx = 0

    kimlik = b"\x7fELF" + bytes([ELFCLASS64, ELFDATA2LSB, 1, 0]) + b"\x00" * 8
    baslik = kimlik + struct.pack(
        "<HHIQQQIHHHHHH",
        e_type,
        e_machine,
        1,
        e_entry,
        phoff,
        shoff,
        0,
        64,
        56,
        len(phdrler),
        64,
        shnum,
        sec_shstrndx,
    )
    govde[:64] = baslik
    return bytes(govde)


def elf_yaz(kok, ad, **ayarlar):
    yol = Path(kok) / ad
    veri = elf64_kur(**ayarlar)
    yol.write_bytes(veri)
    return yol
