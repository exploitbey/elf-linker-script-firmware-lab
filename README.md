# ELF Bağlayıcı Betikleri (Linker Scripts), VMA vs LMA Mimarisi ve Ham ELF64 Segment Denetimi

**Yazar:** expo  
**Repo:** https://github.com/exploitbey/elf-linker-script-firmware-lab

Bu laboratuvar; **GNU `ld` bağlayıcı betiklerinin (linker scripts)** ikili dosyaların bellek düzenini nasıl şekillendirdiğini, gömülü sistemlerde (bare-metal firmware) **`VMA` (Virtual Memory Address)** ile **`LMA` (Load Memory Address)** ayrımının `AT>` direktifiyle nasıl çalıştığını, Linux kullanıcı alanında **özel ELF bölümleriyle** otomatik komut kaydının (`initcall` deseni) nasıl kurulduğunu ve **Blue Team / DFIR** ekiplerinin ham **ELF64** baytlarını harici araçsız nasıl denetleyebileceğini uçtan uca gösterir.

**Test Ortamı:** `GCC 15.2.0 (Debian 15.2.0-7)` · `GNU ld / objcopy / readelf 2.45` · `x86_64 Linux`

---

## Mimari ve Laboratuvar Modülleri

### 1. Bare-Metal Bağlayıcı Betiği & Firmware (`firmware_harita.ld`, `baremetal_firmware.c`)
- `MEMORY` ve `PHDRS` bloklarıyla iki ayrı fiziksel bellek alanı (**`ROM_FLASH` `0x00100000` RX** ve **`SRAM_BELLEK` `0x00200000` RW**) tanımlar.
- `.data` bölümünü `> SRAM_BELLEK AT> ROM_FLASH` ile **VMA = SRAM**, **LMA = Flash** olarak yerleştirir.
- Standart kütüphane olmadan (`-ffreestanding -nostdlib`) çalışan `baslangic_yukleyici()` açılış rutini, `.data` kopyasını Flash'tan SRAM'e taşır ve `.bss` alanını sıfırlar.
- `objcopy -O binary` ile doğrudan Flash'a yazılabilir ham `baremetal_firmware.bin` imajı üretilir.

### 2. Kullanıcı Alanında Özel Linker Bölümü (`eklenti_bolum.ld`, `eklenti_motoru.c`)
- Varsayılan sistem linker betiğini bozmadan `INSERT AFTER .rodata;` ile `.komut_tablosu` bölümünü enjekte eder.
- `KOMUT_KAYDET()` makrosuyla eklenen komutlar, `main()` içinde manuel bir liste olmadan `__start_komut_tablosu` .. `__stop_komut_tablosu` sınırlarından otomatik keşfedilip çalıştırılır.

### 3. Sıfır Bağımlılıklı Ham ELF64 Segment & Bölüm Denetçisi (`elf_segment_denetci.py`)
- Harici araç çağırmadan saf Python (`struct`) ile `Elf64_Ehdr`, `Elf64_Phdr` ve `Elf64_Shdr` tablolarını sınır kontrolleriyle ayrıştırır.
- **VMA/LMA ayrımı**, **RWX (W^X ihlali) segment**, **çalıştırılabilir özel bölüm**, **ABI dışı bölüm adı** ve **silinmiş section header** anomalilerini yakalar.
- SIEM/CI-CD uyumlu `--json` çıktısı sunar ve bulgu tespit ettiğinde maskelemeden çıkış kodu **`2`** döner (temizse **`0`**).

---

## Hızlı Başlangıç

```bash
# Firmware ELF, ham .bin imajı ve eklenti_motoru ikilisini derle
make all

# Özel linker bölümü motorunu çalıştır
make run

# VMA vs LMA, bölüm başlıkları, semboller ve ham .bin dökümünü incele
make inspect

# Ham ELF64 denetçisini çalıştır (bulgu varsa exit code 2 döner)
python3 elf_segment_denetci.py baremetal_firmware.elf
python3 elf_segment_denetci.py eklenti_motoru
python3 elf_segment_denetci.py /bin/ls
```

---

## Dosyalar

| Dosya | Açıklama |
| :--- | :--- |
| `firmware_harita.ld` | `ROM_FLASH` / `SRAM_BELLEK` ve `VMA != LMA` (`AT>`) bare-metal linker betiği |
| `baremetal_firmware.c` | `-nostdlib` açılış yükleyicisi (`.data` kopyalama, `.bss` sıfırlama) |
| `eklenti_bolum.ld` | `INSERT AFTER .rodata;` ile `.komut_tablosu` özel bölüm tanımlayıcısı |
| `eklenti_motoru.c` | `initcall` benzeri otomatik komut keşif ve çalıştırma motoru |
| `elf_segment_denetci.py` | Sıfır bağımlılıklı ham ELF64 segment ve bölüm anomali denetçisi |
| `Makefile` | Derleme, çalışma, ikili inceleme ve denetim hedefleri |

---

*Bu çalışma tamamen sistem programlama, gömülü yazılım mimarisi, tersine mühendislik ve adli bilişim (DFIR) araştırmaları amacıyla hazırlanmıştır.*
