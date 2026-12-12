#include <stdint.h>

extern uint32_t _estack;

void Reset_Handler(void);
void Default_Handler(void);

__attribute__((section(".isr_vector")))
const uint32_t vector_table[] = {
    (uint32_t)&_estack,
    (uint32_t)Reset_Handler,
    (uint32_t)Default_Handler,
    (uint32_t)Default_Handler,
};

volatile int g_last_result = 0;
volatile uint32_t g_ring_buf[64] = {0};

const uint32_t g_cal_lut[128] = {
    100u, 102u, 104u, 106u, 108u, 110u, 112u, 114u,
    116u, 118u, 120u, 122u, 124u, 126u, 128u, 130u,
};

__attribute__((noinline))
int trigger_div_by_zero(int numerator, int denominator)
{
    volatile int num = numerator;
    volatile int den = denominator;
    return num / den;
}

__attribute__((noinline))
uint32_t read_unclocked_usart(void)
{
    volatile uint32_t *usart1_sr = (volatile uint32_t *)0x40011000u;
    volatile uint32_t *usart1_dr = (volatile uint32_t *)0x40011004u;
    uint32_t status = *usart1_sr;
    uint32_t data = *usart1_dr;
    return (status & 0xFFu) + (data & 0x1FFu);
}

__attribute__((noinline))
uint32_t filter_sensor_samples(uint32_t count)
{
    uint32_t acc = 0;
    for (uint32_t i = 0; i < count && i < 64u; ++i) {
        g_ring_buf[i] = g_cal_lut[i & 127u] + i;
        acc += g_ring_buf[i];
    }
    return acc;
}

int main(void)
{
    g_last_result = trigger_div_by_zero(100, 0);
    g_last_result += (int)read_unclocked_usart();
    g_last_result += (int)filter_sensor_samples(16u);
    return g_last_result;
}

void Reset_Handler(void)
{
    (void)main();
    for (;;) {
        __asm volatile ("nop");
    }
}

void Default_Handler(void)
{
    for (;;) {
        __asm volatile ("nop");
    }
}
