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
    volatile uint32_t *usart1_dr = (volatile uint32_t *)0x40011004u;
    return *usart1_dr;
}

__attribute__((noinline))
void invoke_bad_callback(uint32_t raw_addr)
{
    typedef void (*cb_t)(void);
    cb_t fn = (cb_t)(raw_addr & ~1u);
    fn();
}

int main(void)
{
    g_last_result = trigger_div_by_zero(100, 0);
    g_last_result += (int)read_unclocked_usart();
    invoke_bad_callback(0x08000100u);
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
