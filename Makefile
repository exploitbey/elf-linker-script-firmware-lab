# Makefile — ELF Linker Script, VMA/LMA Firmware & Özel Bölüm Analiz Laboratuvarı
# Yazar: expo

CC = gcc
OBJCOPY = objcopy
READELF = readelf
NM = nm
PYTHON = python3

.PHONY: all run inspect audit clean

all: baremetal_firmware.elf baremetal_firmware.bin eklenti_motoru

baremetal_firmware.elf: baremetal_firmware.c firmware_harita.ld
	$(CC) -std=c11 -Wall -Wextra -O2 -ffreestanding -fno-pie -no-pie -nostdlib \
		-Wl,--build-id=none -Wl,-z,noexecstack -T firmware_harita.ld \
		-o $@ baremetal_firmware.c

baremetal_firmware.bin: baremetal_firmware.elf
	$(OBJCOPY) -O binary $< $@

eklenti_motoru: eklenti_motoru.c eklenti_bolum.ld
	$(CC) -std=c11 -Wall -Wextra -O2 -Wl,-T,eklenti_bolum.ld -o $@ eklenti_motoru.c

run: eklenti_motoru
	./eklenti_motoru

inspect: all
	@echo "=== baremetal_firmware.elf: Program Headers (VMA vs LMA) ==="
	$(READELF) -l baremetal_firmware.elf
	@echo "=== baremetal_firmware.elf: Section Headers ==="
	$(READELF) -S baremetal_firmware.elf
	@echo "=== baremetal_firmware.elf: Linker Sembolleri ==="
	$(NM) -n baremetal_firmware.elf
	@echo "=== baremetal_firmware.bin: Ham Flash Imaji ==="
	ls -l baremetal_firmware.bin
	od -Ax -tx1z baremetal_firmware.bin
	@echo "=== eklenti_motoru: .komut_tablosu Bolumu ==="
	$(READELF) -S eklenti_motoru | grep komut_tablosu

# Not: Denetci bulgu tespit ettiginde bilerek exit code 2 dondurur (maskeleme yok).
audit: all
	$(PYTHON) elf_segment_denetci.py baremetal_firmware.elf
	$(PYTHON) elf_segment_denetci.py eklenti_motoru

clean:
	rm -f baremetal_firmware.elf baremetal_firmware.bin eklenti_motoru
