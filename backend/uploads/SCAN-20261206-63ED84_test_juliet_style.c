#include <stdio.h>
#include <string.h>

void CWE121_Stack_Based_Buffer_Overflow__CWE805_char_declare_loop_01_bad()
{
    char * data;
    char dataBadBuffer[50];
    char dataGoodBuffer[100];
    data = dataBadBuffer;
    data[0] = '\0';
    {
        size_t i;
        char source[100];
        memset(source, 'C', 100-1);
        source[100-1] = '\0';
        for (i = 0; i < 100; i++)
        {
            data[i] = source[i];
        }
        data[100-1] = '\0';
        printf("%s\n", data);
    }
}

void CWE121_Stack_Based_Buffer_Overflow__char_declare_cpy_01_bad()
{
    char * data;
    char dataBadBuffer[10];
    char dataGoodBuffer[10+1];
    data = dataBadBuffer;
    data[0] = '\0';
    {
        char source[10+1] = "AAAAAAAAAA";
        strcpy(data, source);
        printf("%s\n", data);
    }
}

int main()
{
    CWE121_Stack_Based_Buffer_Overflow__CWE805_char_declare_loop_01_bad();
    CWE121_Stack_Based_Buffer_Overflow__char_declare_cpy_01_bad();
    return 0;
}