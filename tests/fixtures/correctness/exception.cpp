// Mixed ordinary and exception-aware frame records. Analyzed, never run.
#include <cstdlib>

extern "C" {
__attribute__((noinline)) void stop_now(int code) {
    std::exit(code);
}

__attribute__((noinline)) int sometimes_stops(int code) {
    if (code == 7) std::abort();
    return code + 1;
}

__attribute__((noipa)) int from_handler(int value) {
    return value + 3;
}

__attribute__((noipa)) int maybe_throws(int code) {
    if (code < 0) throw code;
    return code;
}

__attribute__((noinline)) int catches(int code) {
    try {
        if (code > 0) throw code;
        return maybe_throws(code);
    } catch (int value) {
        return from_handler(value);
    }
}

__attribute__((noinline)) int caller(int code) {
    int result = sometimes_stops(code);
    if (code == 2) stop_now(code);
    return result + catches(code);
}
}

int main(int argc, char **) { return caller(argc); }
