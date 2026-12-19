#include <stdio.h>

void test_crypto_all(void);
void test_protocol_all(void);
void test_state_machine_all(void);

int main(void) {
    printf("========================================\n");
    printf("   MiniRJ C99 Core Unit Test Suite     \n");
    printf("========================================\n");

    test_crypto_all();
    test_protocol_all();
    test_state_machine_all();

    printf("========================================\n");
    printf("         ALL TESTS PASSED!              \n");
    printf("========================================\n");
    return 0;
}
