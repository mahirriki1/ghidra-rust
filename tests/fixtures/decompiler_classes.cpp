// Original C++ fixture with two related tables and an unrelated callback array in C.
#if defined(_WIN32)
#define PUBLIC __declspec(dllexport)
#define NOINLINE __declspec(noinline)
#else
#define PUBLIC __attribute__((visibility("default")))
#define NOINLINE __attribute__((noinline))
#endif

namespace sample {
class PUBLIC Meter {
public:
    explicit Meter(int bias) : bias_(bias) {}
    virtual NOINLINE int adjust(int input) const;
    virtual NOINLINE int scale(int input) const;
protected:
    int bias_;
};

class PUBLIC Batch : public Meter {
public:
    explicit Batch(int bias) : Meter(bias) {}
    NOINLINE int adjust(int input) const override;
    NOINLINE int scale(int input) const override;
};

int Meter::adjust(int input) const { return input + bias_; }
int Meter::scale(int input) const { return input * 2 + bias_; }
int Batch::adjust(int input) const { return input - bias_; }
int Batch::scale(int input) const { return input * 3 - bias_; }
}

extern "C" PUBLIC NOINLINE int dispatch_sample(const sample::Meter *meter, int n) {
    int value = meter->adjust(n);
    return meter->scale(value) + 1;
}

extern "C" PUBLIC NOINLINE int choose_meter(int n, int second) {
    sample::Meter single(3);
    sample::Batch batch(5);
    return dispatch_sample(second ? &batch : &single, n);
}

#ifndef _WIN32
int main() {
    return choose_meter(4, 1) == -7 ? 0 : 1;
}
#endif
