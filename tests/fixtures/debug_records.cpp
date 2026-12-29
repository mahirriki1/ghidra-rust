// Original freestanding fixture. Build from the same source with CodeView
// and DWARF, or use a Darwin target for the independent LP64 assertions.
#if defined(_WIN32)
#define EXPORT extern "C" __declspec(dllexport) __declspec(noinline)
#else
#define EXPORT extern "C" __attribute__((noinline))
#endif

struct Link;
struct Queue {
    Link *first;
    Link *last;
};

struct Link {
    unsigned int code;
    Link *next;
    Queue *owner;
};

struct Dispatcher {
    int (*apply)(Dispatcher *, Link *, int);
    void (*clear)(Dispatcher *);
};

struct MessageSink {
    int (*emit)(int, ...);
};

class Coordinates {
public:
    short x;
    short y;
    static int ignored;
    int sum() const { return x + y; }
};

enum class Mode : unsigned short { normal = 0, extended = 257 };

union Value {
    unsigned int raw;
    unsigned short halves[2];
};

struct Flags {
    unsigned int ready : 1;
    unsigned int count : 11;
    unsigned int channel : 4;
};

struct Packet {
    unsigned char marker;
    Mode mode;
    Value value;
    Coordinates point;
    Flags flags;
    Link *head;
    unsigned char bytes[3][5];
};

#pragma pack(push, 1)
struct Packed {
    unsigned char tag;
    unsigned int number;
};
#pragma pack(pop)

struct Header { int sequence; };
class Envelope : public Header {
public:
    Packet *packet;
};

struct NativeLayout {
    char kind;
    long count;
    long double weight;
    void *next;
};

#if defined(_MSC_VER) && !defined(__clang__)
#include <stddef.h>
#define OFFSET(type, field) offsetof(type, field)
#else
#define OFFSET(type, field) __builtin_offsetof(type, field)
#endif
static_assert(OFFSET(Packet, value) == 4, "value");
static_assert(OFFSET(Packet, head) == 16, "pointer");
static_assert(OFFSET(Packet, bytes) == 16 + sizeof(void *), "payload offset");
static_assert(sizeof(Packet) == (sizeof(void *) == 8 ? 40 : 36), "packet size");
static_assert(alignof(Packet) == sizeof(void *), "packet alignment");
static_assert(sizeof(Link) == 3 * sizeof(void *), "recursive link size");
static_assert(sizeof(Envelope) == 2 * sizeof(void *), "base subobject");
static_assert(OFFSET(Dispatcher, clear) == sizeof(void *), "callback");
static_assert(sizeof(Dispatcher) == 2 * sizeof(void *), "callback table");
static_assert(sizeof(Packed) == 5, "packing");
#if defined(__APPLE__) && defined(__x86_64__)
static_assert(sizeof(NativeLayout) == 48, "Darwin LP64");
static_assert(alignof(NativeLayout) == 16, "Darwin alignment");
static_assert(OFFSET(NativeLayout, next) == 32, "Darwin tail");
#endif

EXPORT int inspect_packet(Packet *packet, int scale) {
    int base = packet->point.sum();
    return base * scale + packet->bytes[2][3] + packet->head->code;
}

EXPORT int read_envelope(Envelope *message, Packed *extra) {
    return message->sequence + message->packet->value.raw + extra->number;
}

EXPORT long read_native(NativeLayout *layout) {
    return layout->count;
}

EXPORT unsigned int read_queue(Queue *queue) {
    return queue->first->code + queue->last->code;
}

EXPORT int plus_weight(int quantity, int weight) {
    return quantity + weight * 3;
}

EXPORT int dispatch(Dispatcher *self, Link *item, int value, MessageSink *sink) {
    int result = self->apply(self, item, value);
    self->clear(self);
    return sink->emit(result, value);
}
