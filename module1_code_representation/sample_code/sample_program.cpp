#include <iostream>
#include <cstring>

class DataProcessor {
private:
    char* data;
    size_t size;
    
public:
    DataProcessor(const char* input) {
        size = strlen(input);
        data = new char[size + 1];
        strcpy(data, input);
    }
    
    ~DataProcessor() {
        delete[] data;
    }
    
    void process() {
        // Potential vulnerability: access beyond bounds
        for (size_t i = 0; i <= size; i++) {
            std::cout << data[i];
        }
    }
    
    void display() const {
        std::cout << "Data: " << data << std::endl;
    }
};

int main() {
    DataProcessor dp("Hello, World!");
    dp.process();
    dp.display();
    return 0;
}