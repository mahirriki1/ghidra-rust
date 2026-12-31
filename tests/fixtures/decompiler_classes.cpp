// Original C++ fixture with related tables and an unrelated callback array in C.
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
    explicit constexpr Meter(int bias) : bias_(bias) {}
    virtual NOINLINE int adjust(int input) const;
    virtual NOINLINE int scale(int input) const;
    virtual NOINLINE int bias() const;
protected:
    int bias_;
};

class PUBLIC Batch : public Meter {
public:
    explicit Batch(int bias) : Meter(bias) {}
    NOINLINE int adjust(int input) const override;
    NOINLINE int scale(int input) const override;
};

int Meter::bias() const { return bias_; }
#ifndef _WIN32
class PUBLIC Counter : public Batch {
public:
    using Batch::Batch;
    NOINLINE int adjust(int input) const override;
};
int Counter::adjust(int input) const { return input + 9; }
#endif
int Meter::adjust(int input) const { return input + bias_; }
int Meter::scale(int input) const { return input * 2 + bias_; }
int Batch::adjust(int input) const { return input - bias_; }
int Batch::scale(int input) const { return input * 3 - bias_; }
}

// Both functions use the same virtual slot. Only one receiver address
// is itself stored in read-only memory. A volatile pointer load keeps the
// indirect dispatch visible even when optimizing the rest of the function.
static constexpr sample::Meter desktop_meter(7);
#if defined(_MSC_VER)
#pragma section(".meter", read)
__declspec(allocate(".meter"))
#else
__attribute__((section(".data.rel.ro")))
#endif
static const sample::Meter *const volatile fixed_receiver = &desktop_meter;
static const sample::Meter *volatile current_receiver = &desktop_meter;

extern "C" PUBLIC NOINLINE int fixed_meter_scale(int n) {
    return fixed_receiver->scale(n) + 2;
}

extern "C" PUBLIC NOINLINE int current_meter_scale(int n) {
    return current_receiver->scale(n) + 2;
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
