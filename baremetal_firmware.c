/*
 * baremetal_firmware.c — Freestanding Açılış Yükleyicisi ve Gömülü Firmware Örneği
 * Yazar: expo
 *
 * Standart C kütüphanesi (libc) olmadan, yalnızca firmware_harita.ld tarafından
 * üretilen linker sembollerini kullanarak .data bölümünü Flash (LMA) üzerinden
 * SRAM (VMA) alanına kopyalar ve .bss bölümünü sıfırlar.
 *
 * Derleme:
 *   gcc -std=c11 -Wall -Wextra -O2 -ffreestanding -fno-pie -no-pie -nostdlib \
 *       -Wl,--build-id=none -Wl,-z,noexecstack -T firmware_harita.ld \
 *       -o baremetal_firmware.elf baremetal_firmware.c
 */

#include <stdint.h>

/* firmware_harita.ld tarafından dışarı aktarılan bellek sınır sembolleri */
extern uint8_t _veri_lma_baslangic[];
extern uint8_t _veri_vma_baslangic[];
extern uint8_t _veri_vma_bitis[];
extern uint8_t _bss_baslangic[];
extern uint8_t _bss_bitis[];

/* .rodata: Flash içinde salt-okunur olarak saklanır */
const char surum_etiketi[] = "FIRMWARE_EXPO_V1";

/* .data: İlk değerleri Flash'ta (LMA), çalışma zamanı kopyası SRAM'de (VMA) durur */
volatile uint32_t cihaz_sihirli_kodu = 0xCAFEBABEU;
char cihaz_adi[32] = "THT-GOMULU-LAB-V1";

/* .bss (NOLOAD): Flash'ta 0 bayt yer kaplar, açılışta SRAM'de sıfırlanır */
volatile uint8_t calisma_tamponu[256];

/* Ana firmware mantığı (SRAM'e kopyalanmış verileri ve sıfırlanmış .bss alanını kullanır) */
static void firmware_ana(void) {
    if (cihaz_sihirli_kodu == 0xCAFEBABEU) {
        cihaz_sihirli_kodu = 0x1337C0DEU;
    }

    for (uint32_t i = 0; i < 16U; i++) {
        calisma_tamponu[i] = (uint8_t)surum_etiketi[i];
    }
    calisma_tamponu[16] = (uint8_t)(cihaz_adi[0]);
}

/*
 * Reset Handler / Başlangıç Yükleyicisi:
 * Linker betiğinde ENTRY(baslangic_yukleyici) olarak tanımlıdır ve .text.baslangic
 * bölümüne yerleştirildiği için Flash başlangıcına (0x00100000) oturur.
 */
__attribute__((section(".text.baslangic"), noreturn))
void baslangic_yukleyici(void) {
    /* 1) .data bölümünü Flash (LMA) -> SRAM (VMA) konumuna kopyala */
    volatile uint8_t *kaynak = _veri_lma_baslangic;
    volatile uint8_t *hedef  = _veri_vma_baslangic;
    while (hedef < _veri_vma_bitis) {
        *hedef++ = *kaynak++;
    }

    /* 2) .bss bölümünü SRAM içinde sıfırla */
    volatile uint8_t *bss = _bss_baslangic;
    while (bss < _bss_bitis) {
        *bss++ = 0U;
    }

    /* 3) Firmware ana rutinine geç */
    firmware_ana();

    /* Çıkış yapacak işletim sistemi olmadığı için güvenli sonsuz döngü */
    for (;;) {
        __asm__ __volatile__("" : : : "memory");
    }
}
