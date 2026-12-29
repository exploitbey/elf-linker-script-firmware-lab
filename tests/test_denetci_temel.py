import struct

import pytest

import elf_segment_denetci as denetci
from elf_uretici import (
    PF_R,
    PF_W,
    PF_X,
    PT_LOAD,
    PT_NOTE,
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHF_WRITE,
    bolum,
    elf64_kur,
    elf_yaz,
    phdr,
)


def temiz_kurulum(tmp_path, ad="temiz.elf", phdrler=None, bolumler=None):
    if phdrler is None:
        phdrler = [
            phdr(PT_LOAD, PF_R | PF_X, offset=0x1000, vaddr=0x00401000, paddr=0x00401000, filesz=0x20, memsz=0x20, align=0x1000),
            phdr(PT_LOAD, PF_R | PF_W, offset=0x2000, vaddr=0x00402000, paddr=0x00402000, filesz=0x10, memsz=0x18, align=0x1000),
        ]
    if bolumler is None:
        bolumler = [
            bolum(".text", flags=SHF_ALLOC | SHF_EXECINSTR, addr=0x00401000, boyut=0x20),
            bolum(".rodata", flags=SHF_ALLOC, addr=0x00401020, boyut=0x08),
            bolum(".data", flags=SHF_ALLOC | SHF_WRITE, addr=0x00402000, boyut=0x10),
            bolum(".bss", flags=SHF_ALLOC | SHF_WRITE, addr=0x00402010, boyut=0x08),
            bolum(".comment", flags=0, boyut=0x0C),
        ]
    return elf_yaz(tmp_path, ad, phdrler=phdrler, bolumler=bolumler)


class TestAralikGuvenliMi:
    def test_tam_sinirda_dogru(self):
        assert denetci.aralik_guvenli_mi(10, 90, 100) is True

    def test_sifir_boyut_sonda_dogru(self):
        assert denetci.aralik_guvenli_mi(100, 0, 100) is True

    def test_boyut_bir_fazla(self):
        assert denetci.aralik_guvenli_mi(10, 91, 100) is False

    def test_ofset_dosya_disi(self):
        assert denetci.aralik_guvenli_mi(101, 0, 100) is False

    def test_negatif_ofset(self):
        assert denetci.aralik_guvenli_mi(-1, 10, 100) is False

    def test_negatif_boyut(self):
        assert denetci.aralik_guvenli_mi(0, -5, 100) is False


class TestBayrakMetni:
    @pytest.mark.parametrize(
        ("p_flags", "beklenen"),
        [
            (0, "---"),
            (PF_R, "R--"),
            (PF_W, "-W-"),
            (PF_X, "--X"),
            (PF_R | PF_X, "R-X"),
            (PF_R | PF_W, "RW-"),
            (PF_W | PF_X, "-WX"),
            (PF_R | PF_W | PF_X, "RWX"),
        ],
    )
    def test_bilinen_bayraklar(self, p_flags, beklenen):
        assert denetci.bayrak_metni(p_flags) == beklenen

    def test_yuksek_bitler_yok_sayilir(self):
        assert denetci.bayrak_metni(0x0FFFFFF8 | PF_R | PF_X) == "R-X"


class TestCstrOku:
    def test_null_ile_biten_dize(self):
        assert denetci.cstr_oku(b"\x00.text\x00.rodata\x00", 1) == ".text"

    def test_son_dize(self):
        assert denetci.cstr_oku(b"\x00.text\x00.rodata\x00", 7) == ".rodata"

    def test_sifir_ofset_bos_dize(self):
        assert denetci.cstr_oku(b"\x00.text\x00", 0) == ""

    def test_null_yoksa_tablonun_sonuna_kadar(self):
        assert denetci.cstr_oku(b"\x00.bozuk", 1) == ".bozuk"

    def test_ofset_tablo_disinda(self):
        assert denetci.cstr_oku(b"\x00.text\x00", 99) == "<OUT_OF_RANGE>"

    def test_bos_tablo(self):
        assert denetci.cstr_oku(b"", 0) == "<OUT_OF_RANGE>"


class TestTemizElf:
    def test_durum_temiz_ve_bulgu_yok(self, tmp_path):
        rapor = denetci.elf_denetle(temiz_kurulum(tmp_path))
        assert rapor["durum"] == "TEMİZ"
        assert rapor["bulgular"] == []

    def test_ustbilgi_alanlari(self, tmp_path):
        yol = temiz_kurulum(tmp_path)
        rapor = denetci.elf_denetle(yol)
        assert rapor["dosya"] == str(yol)
        assert rapor["boyut"] == yol.stat().st_size
        assert rapor["tur"] == "ET_EXEC (Sabit Çalıştırılabilir)"
        assert rapor["makine"] == 62
        assert rapor["giris_noktasi"] == "0x00100000"
        assert rapor["pt_load_sayisi"] == 2
        assert rapor["bolum_sayisi"] == 7

    def test_pt_load_segment_alanlari(self, tmp_path):
        rapor = denetci.elf_denetle(temiz_kurulum(tmp_path))
        ilk, ikinci = rapor["segmentler"]
        assert ilk == {
            "indeks": 0,
            "offset": "0x00001000",
            "vma": "0x00401000",
            "lma": "0x00401000",
            "filesz": "0x20",
            "memsz": "0x20",
            "bayrak": "R-X",
            "hizalama": "0x1000",
        }
        assert ikinci["indeks"] == 1
        assert ikinci["bayrak"] == "RW-"
        assert ikinci["filesz"] == "0x10"
        assert ikinci["memsz"] == "0x18"

    def test_pt_load_olmayan_segmentler_atlanir(self, tmp_path):
        phdrler = [
            phdr(4, PF_R, offset=0x40, vaddr=0x400040, filesz=0x20, memsz=0x20, align=4),
            phdr(PT_LOAD, PF_R | PF_X, offset=0x1000, vaddr=0x401000, paddr=0x401000, filesz=0x20, memsz=0x20, align=0x1000),
            phdr(PT_NOTE, PF_R, offset=0x200, vaddr=0x400200, filesz=0x10, memsz=0x10, align=4),
            phdr(PT_LOAD, PF_R | PF_W, offset=0x2000, vaddr=0x402000, paddr=0x402000, filesz=0x10, memsz=0x10, align=0x1000),
        ]
        rapor = denetci.elf_denetle(temiz_kurulum(tmp_path, "karisik.elf", phdrler=phdrler))
        assert rapor["pt_load_sayisi"] == 2
        assert [s["indeks"] for s in rapor["segmentler"]] == [1, 3]
        assert rapor["bulgular"] == []

    def test_program_header_yoksa_segment_listesi_bos(self, tmp_path):
        rapor = denetci.elf_denetle(temiz_kurulum(tmp_path, "phdr_yok.elf", phdrler=[]))
        assert rapor["segmentler"] == []
        assert rapor["pt_load_sayisi"] == 0
        assert rapor["durum"] == "TEMİZ"

    def test_farkli_elf_turleri_adlandirilir(self, tmp_path):
        for e_type, parca in [(2, "ET_EXEC"), (3, "ET_DYN"), (4, "ET_CORE")]:
            yol = tmp_path / f"tur_{e_type}.elf"
            yol.write_bytes(elf64_kur(phdrler=[], bolumler=[bolum(".text", flags=SHF_ALLOC | SHF_EXECINSTR)], e_type=e_type))
            rapor = denetci.elf_denetle(yol)
            assert parca in rapor["tur"]

    def test_bilinmeyen_elf_turu_sayi_olarak_doner(self, tmp_path):
        yol = tmp_path / "bilinmeyen.elf"
        yol.write_bytes(elf64_kur(phdrler=[], bolumler=[bolum(".text", flags=SHF_ALLOC | SHF_EXECINSTR)], e_type=0xFE00))
        rapor = denetci.elf_denetle(yol)
        assert rapor["tur"] == str(0xFE00)


class TestGecersizDosyalar:
    def test_bos_dosya(self, tmp_path):
        yol = tmp_path / "bos.elf"
        yol.write_bytes(b"")
        with pytest.raises(ValueError, match="Geçerli bir ELF dosyası değil"):
            denetci.elf_denetle(yol)

    def test_sihirli_bayt_yanlis(self, tmp_path):
        yol = tmp_path / "metin.elf"
        yol.write_bytes(b"MZ" + b"\x00" * 100)
        with pytest.raises(ValueError, match="Geçerli bir ELF dosyası değil"):
            denetci.elf_denetle(yol)

    def test_64_bayttan_kisa_elf(self, tmp_path):
        yol = tmp_path / "kisa.elf"
        yol.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 25)
        with pytest.raises(ValueError, match="Geçerli bir ELF dosyası değil"):
            denetci.elf_denetle(yol)

    def test_32_bit_elf_reddedilir(self, tmp_path):
        veri = bytearray(elf64_kur(bolumler=[bolum(".text", flags=SHF_ALLOC | SHF_EXECINSTR)]))
        veri[4] = 1
        yol = tmp_path / "elf32.elf"
        yol.write_bytes(bytes(veri))
        with pytest.raises(ValueError, match="64-bit Little-Endian"):
            denetci.elf_denetle(yol)

    def test_big_endian_elf_reddedilir(self, tmp_path):
        veri = bytearray(elf64_kur(bolumler=[bolum(".text", flags=SHF_ALLOC | SHF_EXECINSTR)]))
        veri[5] = 2
        yol = tmp_path / "buyuk_uclu.elf"
        yol.write_bytes(bytes(veri))
        with pytest.raises(ValueError, match="64-bit Little-Endian"):
            denetci.elf_denetle(yol)

    def test_ehsize_kucukse_hata(self, tmp_path):
        veri = bytearray(elf64_kur(bolumler=[bolum(".text", flags=SHF_ALLOC | SHF_EXECINSTR)]))
        struct.pack_into("<H", veri, 52, 52)
        yol = tmp_path / "ehsize.elf"
        yol.write_bytes(bytes(veri))
        with pytest.raises(ValueError, match="başlık boyutu: 52"):
            denetci.elf_denetle(yol)

    def test_program_header_tablosu_dosya_disina_tasar(self, tmp_path):
        phdrler = [phdr(PT_LOAD, PF_R | PF_X, offset=0x1000, vaddr=0x401000, paddr=0x401000, filesz=0x20, memsz=0x20)]
        veri = bytearray(elf64_kur(phdrler=phdrler, bolumler=[bolum(".text", flags=SHF_ALLOC | SHF_EXECINSTR)]))
        struct.pack_into("<H", veri, 56, 500)
        yol = tmp_path / "phdr_tasma.elf"
        yol.write_bytes(bytes(veri))
        with pytest.raises(ValueError, match="Program Header tablosu"):
            denetci.elf_denetle(yol)

    def test_phentsize_kucukse_hata(self, tmp_path):
        phdrler = [phdr(PT_LOAD, PF_R | PF_X, offset=0x1000, vaddr=0x401000, paddr=0x401000, filesz=0x20, memsz=0x20)]
        veri = bytearray(elf64_kur(phdrler=phdrler, bolumler=[bolum(".text", flags=SHF_ALLOC | SHF_EXECINSTR)]))
        struct.pack_into("<H", veri, 54, 32)
        yol = tmp_path / "phentsize.elf"
        yol.write_bytes(bytes(veri))
        with pytest.raises(ValueError, match="Program Header tablosu"):
            denetci.elf_denetle(yol)

    def test_section_header_tablosu_dosya_disina_tasar(self, tmp_path):
        veri = bytearray(elf64_kur(bolumler=[bolum(".text", flags=SHF_ALLOC | SHF_EXECINSTR)]))
        struct.pack_into("<H", veri, 60, 400)
        yol = tmp_path / "shdr_tasma.elf"
        yol.write_bytes(bytes(veri))
        with pytest.raises(ValueError, match="Section Header tablosu"):
            denetci.elf_denetle(yol)

    def test_shentsize_kucukse_hata(self, tmp_path):
        veri = bytearray(elf64_kur(bolumler=[bolum(".text", flags=SHF_ALLOC | SHF_EXECINSTR)]))
        struct.pack_into("<H", veri, 58, 40)
        yol = tmp_path / "shentsize.elf"
        yol.write_bytes(bytes(veri))
        with pytest.raises(ValueError, match="Section Header tablosu"):
            denetci.elf_denetle(yol)

    def test_olmayan_dosya_oserror_firlatir(self, tmp_path):
        with pytest.raises(OSError):
            denetci.elf_denetle(tmp_path / "yok.elf")
