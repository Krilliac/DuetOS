/*
 * msvcp_pe - msvcp140.dll runtime smoke for C++ PEs.
 *
 * Freestanding clang-windows-msvc PE (no CRT, entry = mainCRTStartup),
 * linked against our own msvcp140 / vcruntime140 / kernel32 / ntdll
 * import libraries. Drives the real msvcp140.dll exports the way MSVC's
 * <mutex> / <condition_variable> / <thread> / <exception> / <iostream>
 * headers do:
 *
 *   mutex-lock       _Mtx_*: plain + recursive + trylock semantics
 *   mutex-threads    4 _Thrd_start threads x 1000 non-atomic increments
 *                    under one _Mtx must total exactly 4000
 *   cond-handshake   _Cnd_wait / _Cnd_broadcast ping-pong with a worker
 *   at-thread-exit   _Cnd_register_at_thread_exit: a worker returns holding a
 *                    registered mutex; its exit sets the flag and unlocks it
 *   cond-timeout     _Cnd_timedwait times out (THRD_TIMEDOUT) after ~30 ms
 *   thrd-sleep       _Thrd_sleep + _Query_perf_counter elapsed time
 *   mtx-timedlock    _Mtx_timedlock expires on a held mutex, and a waiter
 *                    is woken by the holder's unlock well before its deadline
 *   lockit           std::_Lockit mutual exclusion across threads
 *   x-out-of-range   std::_Xout_of_range caught as std::out_of_range
 *   x-length-error   _Xlength_error caught as std::exception (base match)
 *   x-invalid-arg    _Xinvalid_argument caught as std::logic_error
 *   x-runtime-error  _Xruntime_error caught as std::runtime_error
 *   x-overflow-error _Xoverflow_error caught as std::runtime_error
 *   x-bad-alloc      _Xbad_alloc caught as std::bad_alloc, text preserved
 *   x-bad-function   _Xbad_function_call caught as std::exception
 *   x-catch-all      _Xbad_alloc caught by catch (...)
 *   x-catch-by-value catch (std::exception e) copy-constructs through the
 *                    CatchableType copy function
 *   x-unwind-dtor    a stack object's destructor runs while an _X* throw
 *                    unwinds through its frame
 *   x-regex-error    _Xregex_error caught as std::regex_error / runtime_error
 *   throw-errors     _Throw_Cpp_error / _Throw_C_error caught as std::system_error
 *                    with generic_category(), errc value, and composed what()
 *   system-error-cats generic_category / system_category / _Syserror_map /
 *                    _Winerror_map / _Winerror_message / equivalent
 *   istream-numbers  basic_istream hex / oct / auto-base / exponent parsing
 *   eptr-roundtrip   current_exception + rethrow_exception (twice) +
 *                    copy / compare / destroy
 *   eptr-extra       assign / swap / __ExceptionPtrCopyException
 *   cout-text        std::cout << narrow string
 *   cout-numbers     std::cout << int / unsigned / long long / double
 *
 * Prints `[msvcp] RESULT PASS` and exits 0 only if everything holds. The
 * PE cannot read its own stdout back, so the cout tests check the chaining
 * contract (every insertion returns the same stream) and the smoke profile
 * asserts the printed text: each number is one atomic write on the serial
 * console, so the profile matches the numbers (chosen to be rare), not the
 * whole line, which other tasks' log output can split. A broken formatter
 * fails the smoke rather than slipping through.
 */

typedef unsigned long DWORD;
typedef int BOOL;
typedef void* HANDLE;

extern "C"
{
    __declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
    __declspec(dllimport) BOOL __stdcall WriteConsoleA(HANDLE h, const void* buf, DWORD len, DWORD* written,
                                                       void* resv);
    __declspec(dllimport) void __stdcall ExitProcess(unsigned int code);
}

static void put(const char* s)
{
    DWORD n = 0;
    const char* p = s;
    while (*p)
        ++p;
    WriteConsoleA(GetStdHandle((DWORD)-11), s, (DWORD)(p - s), &n, 0);
}

static void put_dec(long long v)
{
    char buf[24];
    int n = 0;
    unsigned long long u = v < 0 ? 0ULL - (unsigned long long)v : (unsigned long long)v;
    do
    {
        buf[n++] = (char)('0' + (int)(u % 10ULL));
        u /= 10ULL;
    } while (u);
    if (v < 0)
        buf[n++] = '-';
    char out[25];
    for (int i = 0; i < n; ++i)
        out[i] = buf[n - 1 - i];
    out[n] = 0;
    put(out);
}

static bool str_eq(const char* a, const char* b)
{
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == *b;
}

/* ------------------------------------------------------------------
 * The MSVC <xthreads.h> C layer exported by msvcp140.dll.
 * ------------------------------------------------------------------ */

struct xtime
{
    long long sec;
    long nsec;
};

struct ThrdT
{
    void* hnd;
    unsigned int id;
};

enum
{
    kThrdSuccess = 0,
    kThrdTimedout = 2,
    kThrdBusy = 3,
    kMtxPlain = 0x1,
    kMtxRecursive = 0x100
};

extern "C"
{
    __declspec(dllimport) void _Mtx_init_in_situ(void* mtx, int type);
    __declspec(dllimport) void _Mtx_destroy_in_situ(void* mtx);
    __declspec(dllimport) int _Mtx_lock(void* mtx);
    __declspec(dllimport) int _Mtx_trylock(void* mtx);
    __declspec(dllimport) int _Mtx_unlock(void* mtx);
    __declspec(dllimport) int _Mtx_timedlock(void* mtx, const xtime* xt);
    __declspec(dllimport) int _Mtx_current_owns(void* mtx);
    __declspec(dllimport) void _Cnd_init_in_situ(void* cnd);
    __declspec(dllimport) void _Cnd_destroy_in_situ(void* cnd);
    __declspec(dllimport) int _Cnd_wait(void* cnd, void* mtx);
    __declspec(dllimport) int _Cnd_timedwait(void* cnd, void* mtx, const xtime* xt);
    __declspec(dllimport) int _Cnd_broadcast(void* cnd);
    __declspec(dllimport) void _Cnd_register_at_thread_exit(void* cnd, void* mtx, int* ready);
    __declspec(dllimport) int _Thrd_start(ThrdT* thr, int (*fn)(void*), void* arg);
    __declspec(dllimport) int _Thrd_join(ThrdT thr, int* res);
    __declspec(dllimport) void _Thrd_sleep(const xtime* xt);
    __declspec(dllimport) unsigned int _Thrd_hardware_concurrency(void);
    __declspec(dllimport) int xtime_get(xtime* xt, int type);
    __declspec(dllimport) long long _Query_perf_counter(void);
    __declspec(dllimport) long long _Query_perf_frequency(void);
}

/* An _Mtx_internal_imp_t is 80 bytes, a _Cnd_internal_imp_t 72. */
struct alignas(16) MtxStorage
{
    unsigned char bytes[80];
};
struct alignas(16) CndStorage
{
    unsigned char bytes[72];
};

static void xtime_after_ms(xtime* xt, long ms)
{
    xtime_get(xt, 1);
    long long total_ns = (long long)xt->nsec + (long long)ms * 1000000LL;
    xt->sec += total_ns / 1000000000LL;
    xt->nsec = (long)(total_ns % 1000000000LL);
}

/* ------------------------------------------------------------------
 * std::exception family, declared the way MSVC's headers lay it out so
 * the catch handlers' TypeDescriptor names (".?AVout_of_range@std@@")
 * match what msvcp140.dll throws. Nothing here is constructed by the
 * PE: the objects come from the DLL.
 * ------------------------------------------------------------------ */

namespace std
{
class exception
{
  public:
    exception() : m_what(0), m_do_free(0) {}
    exception(const exception& o) : m_what(o.m_what), m_do_free(0) {}
    virtual ~exception() {}
    virtual const char* what() const { return m_what ? m_what : "Unknown exception"; }

  private:
    const char* m_what;
    int m_do_free;
};
class logic_error : public exception
{
};
class out_of_range : public logic_error
{
};
class length_error : public logic_error
{
};
class invalid_argument : public logic_error
{
};
class runtime_error : public exception
{
};
class overflow_error : public runtime_error
{
};
class bad_alloc : public exception
{
};
class bad_function_call : public exception
{
};
class regex_error : public runtime_error
{
};

class error_code;
class error_condition;

/* Release x64 MSVC std::string ABI (32 bytes, SSO capacity 15). */
struct MsvcStrView
{
    union
    {
        char buf[16];
        char* ptr;
    } bx;
    unsigned long long size;
    unsigned long long res;

    const char* c_str() const { return res > 15ULL ? bx.ptr : bx.buf; }
};

class error_category
{
  public:
    virtual ~error_category() noexcept = default;
    virtual const char* name() const noexcept = 0;
    virtual MsvcStrView message(int) const = 0;
    virtual error_condition default_error_condition(int) const noexcept;
    virtual bool equivalent(int, const error_condition&) const noexcept;
    virtual bool equivalent(const error_code&, int) const noexcept;

    bool operator==(const error_category& r) const noexcept { return m_addr == r.m_addr; }
    bool operator!=(const error_category& r) const noexcept { return m_addr != r.m_addr; }

  protected:
    unsigned long long m_addr;
};

class error_code
{
  public:
    error_code(int v, const error_category& c) noexcept : m_val(v), m_cat(&c) {}
    int value() const noexcept { return m_val; }
    const error_category& category() const noexcept { return *m_cat; }

  private:
    int m_val;
    const error_category* m_cat;
};

class error_condition
{
  public:
    error_condition(int v, const error_category& c) noexcept : m_val(v), m_cat(&c) {}
    int value() const noexcept { return m_val; }
    const error_category& category() const noexcept { return *m_cat; }

  private:
    int m_val;
    const error_category* m_cat;
};

class _System_error : public runtime_error
{
  protected:
    error_code m_code;
};

class system_error : public _System_error
{
  public:
    const error_code& code() const noexcept { return m_code; }
};

__declspec(dllimport) const error_category& generic_category() noexcept;
__declspec(dllimport) const error_category& system_category() noexcept;
__declspec(dllimport) const char* _Syserror_map(int);
__declspec(dllimport) int _Winerror_map(int);
__declspec(dllimport) unsigned long _Winerror_message(unsigned long, char*, unsigned long);
namespace regex_constants
{
enum error_type
{
    error_collate = 1,
    error_ctype = 2,
    error_brack = 7
};
} // namespace regex_constants

[[noreturn]] __declspec(dllimport) void _Xbad_alloc();
[[noreturn]] __declspec(dllimport) void _Xbad_function_call();
[[noreturn]] __declspec(dllimport) void _Xlength_error(const char*);
[[noreturn]] __declspec(dllimport) void _Xout_of_range(const char*);
[[noreturn]] __declspec(dllimport) void _Xinvalid_argument(const char*);
[[noreturn]] __declspec(dllimport) void _Xoverflow_error(const char*);
[[noreturn]] __declspec(dllimport) void _Xruntime_error(const char*);
[[noreturn]] __declspec(dllimport) void _Xregex_error(regex_constants::error_type);
[[noreturn]] __declspec(dllimport) void _Throw_C_error(int);
[[noreturn]] __declspec(dllimport) void _Throw_Cpp_error(int);

class _Lockit
{
  public:
    __declspec(dllimport) explicit _Lockit(int kind);
    __declspec(dllimport) ~_Lockit();

  private:
    int m_kind;
};
} // namespace std

/* std::exception_ptr's runtime (16-byte handle). */
__declspec(dllimport) void __ExceptionPtrCreate(void*);
__declspec(dllimport) void __ExceptionPtrDestroy(void*);
__declspec(dllimport) void __ExceptionPtrCopy(void*, const void*);
__declspec(dllimport) void __ExceptionPtrCurrentException(void*);
__declspec(dllimport) void __ExceptionPtrRethrow(const void*);
__declspec(dllimport) bool __ExceptionPtrToBool(const void*);
__declspec(dllimport) bool __ExceptionPtrCompare(const void*, const void*);
__declspec(dllimport) void __ExceptionPtrAssign(void*, const void*);
__declspec(dllimport) void __ExceptionPtrSwap(void*, void*);
__declspec(dllimport) void __ExceptionPtrCopyException(void*, const void*, const void*);
extern "C" __declspec(dllimport) void** __current_exception(void);

/* ------------------------------------------------------------------
 * std::cout, declared as MSVC's <ostream> does (member functions of
 * basic_ostream<char>, imported from the DLL).
 * ------------------------------------------------------------------ */

namespace std
{
template <class C> struct char_traits
{
};

template <class C, class T = char_traits<C>> class basic_streambuf
{
  protected:
    __declspec(dllimport) basic_streambuf();
    __declspec(dllimport) void setg(C*, C*, C*);

  private:
    void* m_vtbl;
    unsigned char m_storage[96]; /* 8 + 96 = 104 bytes (MsvcStreambufA) */
};

class ios_base
{
  public:
    static constexpr int skipws = 0x0001;
    static constexpr int dec = 0x0200;
    static constexpr int oct = 0x0400;
    static constexpr int hex = 0x0800;
    static constexpr int basefield = dec | oct | hex;

    __declspec(dllimport) int flags() const;
    __declspec(dllimport) int setf(int, int);
    __declspec(dllimport) void unsetf(int);
    __declspec(dllimport) bool fail() const;

  protected:
    void* m_vptr;
    unsigned char m_storage[64]; /* 72 bytes total */
};

template <class C, class T = char_traits<C>> class basic_ios : public ios_base
{
  protected:
    __declspec(dllimport) basic_ios();

  private:
    unsigned char m_ios_storage[24]; /* 72 + 24 = 96 bytes (MsvcBasicIos) */
};

template <class C, class T = char_traits<C>> class basic_istream : virtual public basic_ios<C, T>
{
  public:
    __declspec(dllimport) explicit basic_istream(basic_streambuf<C, T>*, bool = false);
    __declspec(dllimport) basic_istream& operator>>(int&);
    __declspec(dllimport) basic_istream& operator>>(unsigned int&);
    __declspec(dllimport) basic_istream& operator>>(double&);
    __declspec(dllimport) basic_istream& operator>>(ios_base& (*)(ios_base&));

  private:
    long long m_chcount;
};

template <class C, class T = char_traits<C>> class basic_ostream
{
  public:
    __declspec(dllimport) basic_ostream& write(const C*, long long);
    __declspec(dllimport) basic_ostream& operator<<(int);
    __declspec(dllimport) basic_ostream& operator<<(unsigned int);
    __declspec(dllimport) basic_ostream& operator<<(long long);
    __declspec(dllimport) basic_ostream& operator<<(unsigned long long);
    __declspec(dllimport) basic_ostream& operator<<(double);
    __declspec(dllimport) basic_ostream& flush();
};

__declspec(dllimport) extern basic_ostream<char> cout;
} // namespace std

/* ------------------------------------------------------------------
 * Tests
 * ------------------------------------------------------------------ */

static int test_mutex_lock()
{
    MtxStorage plain;
    MtxStorage rec;
    _Mtx_init_in_situ(&plain, kMtxPlain);
    _Mtx_init_in_situ(&rec, kMtxRecursive);

    int ok = 1;
    ok &= _Mtx_lock(&plain) == kThrdSuccess;
    ok &= _Mtx_current_owns(&plain) == 1;
    ok &= _Mtx_trylock(&plain) == kThrdBusy; /* plain mutexes do not re-enter */
    ok &= _Mtx_unlock(&plain) == kThrdSuccess;
    ok &= _Mtx_current_owns(&plain) == 0;
    ok &= _Mtx_trylock(&plain) == kThrdSuccess;
    ok &= _Mtx_unlock(&plain) == kThrdSuccess;

    ok &= _Mtx_lock(&rec) == kThrdSuccess;
    ok &= _Mtx_lock(&rec) == kThrdSuccess; /* recursive: owner re-enters */
    ok &= _Mtx_unlock(&rec) == kThrdSuccess;
    ok &= _Mtx_current_owns(&rec) == 1; /* still held once */
    ok &= _Mtx_unlock(&rec) == kThrdSuccess;
    ok &= _Mtx_current_owns(&rec) == 0;

    _Mtx_destroy_in_situ(&plain);
    _Mtx_destroy_in_situ(&rec);
    return ok;
}

struct IncArgs
{
    MtxStorage* mtx;
    volatile long* counter;
    int rounds;
};

static int inc_worker(void* raw)
{
    IncArgs* a = (IncArgs*)raw;
    for (int i = 0; i < a->rounds; ++i)
    {
        _Mtx_lock(a->mtx);
        long v = *a->counter; /* deliberately non-atomic: only the mutex protects it */
        *a->counter = v + 1;
        _Mtx_unlock(a->mtx);
    }
    return 7;
}

static int test_mutex_threads()
{
    static MtxStorage mtx;
    static volatile long counter;
    counter = 0;
    _Mtx_init_in_situ(&mtx, kMtxPlain);
    IncArgs args = {&mtx, &counter, 1000};
    ThrdT t[4];
    int started = 0;
    for (int i = 0; i < 4; ++i)
    {
        if (_Thrd_start(&t[i], inc_worker, &args) == kThrdSuccess)
            ++started;
    }
    int ok = (started == 4);
    for (int i = 0; i < started; ++i)
    {
        int res = 0;
        ok &= _Thrd_join(t[i], &res) == kThrdSuccess;
        ok &= res == 7;
    }
    ok &= counter == 4000;
    _Mtx_destroy_in_situ(&mtx);
    return ok;
}

struct HandshakeState
{
    MtxStorage mtx;
    CndStorage cnd;
    volatile int stage;
};

static int handshake_worker(void* raw)
{
    HandshakeState* s = (HandshakeState*)raw;
    _Mtx_lock(&s->mtx);
    while (s->stage != 1)
        _Cnd_wait(&s->cnd, &s->mtx);
    s->stage = 2;
    _Cnd_broadcast(&s->cnd);
    _Mtx_unlock(&s->mtx);
    return 0;
}

static int test_cond_handshake()
{
    static HandshakeState s;
    s.stage = 0;
    _Mtx_init_in_situ(&s.mtx, kMtxPlain);
    _Cnd_init_in_situ(&s.cnd);
    ThrdT t;
    int ok = _Thrd_start(&t, handshake_worker, &s) == kThrdSuccess;
    if (!ok)
        return 0;
    xtime nap;
    xtime_after_ms(&nap, 10);
    _Thrd_sleep(&nap); /* let the worker reach its wait */
    _Mtx_lock(&s.mtx);
    s.stage = 1;
    _Cnd_broadcast(&s.cnd);
    while (s.stage != 2)
        _Cnd_wait(&s.cnd, &s.mtx);
    _Mtx_unlock(&s.mtx);
    ok &= _Thrd_join(t, 0) == kThrdSuccess;
    ok &= s.stage == 2;
    _Cnd_destroy_in_situ(&s.cnd);
    _Mtx_destroy_in_situ(&s.mtx);
    return ok;
}

struct AtExitState
{
    MtxStorage mtx;
    CndStorage cnd;
    volatile int ready;
    volatile int locked; /* worker holds the mutex and has registered */
};

/* Locks the mutex and returns still holding it, after registering it: the
 * thread's exit must set `ready` and release the mutex. `locked` tells main
 * the worker really owns the mutex, so main's timed lock cannot win the race
 * against the worker's own lock. */
static int at_exit_worker(void* raw)
{
    AtExitState* s = (AtExitState*)raw;
    _Mtx_lock(&s->mtx);
    _Cnd_register_at_thread_exit(&s->cnd, &s->mtx, (int*)&s->ready);
    __atomic_store_n(&s->locked, 1, __ATOMIC_RELEASE);
    return 0;
}

static int test_at_thread_exit()
{
    static AtExitState s;
    s.ready = 0;
    s.locked = 0;
    _Mtx_init_in_situ(&s.mtx, kMtxPlain);
    _Cnd_init_in_situ(&s.cnd);
    ThrdT t;
    if (_Thrd_start(&t, at_exit_worker, &s) != kThrdSuccess)
        return 0;
    /* Wait (bounded, ~2 s) until the worker owns the mutex; otherwise the
     * timed lock below could take the free mutex before the worker does. */
    for (int i = 0; i < 2000 && !__atomic_load_n(&s.locked, __ATOMIC_ACQUIRE); ++i)
    {
        xtime nap;
        xtime_after_ms(&nap, 1);
        _Thrd_sleep(&nap);
    }
    if (!__atomic_load_n(&s.locked, __ATOMIC_ACQUIRE))
    {
        _Thrd_join(t, 0);
        _Cnd_destroy_in_situ(&s.cnd);
        _Mtx_destroy_in_situ(&s.mtx);
        return 0;
    }
    /* Bounded: before the registry existed the mutex stayed locked forever. */
    xtime deadline;
    xtime_after_ms(&deadline, 2000);
    const int rc = _Mtx_timedlock(&s.mtx, &deadline);
    int ok = rc == kThrdSuccess && s.ready == 1;
    if (rc == kThrdSuccess)
        _Mtx_unlock(&s.mtx);
    ok &= _Thrd_join(t, 0) == kThrdSuccess;
    _Cnd_destroy_in_situ(&s.cnd);
    _Mtx_destroy_in_situ(&s.mtx);
    return ok;
}

static int test_cond_timeout()
{
    static MtxStorage mtx;
    static CndStorage cnd;
    _Mtx_init_in_situ(&mtx, kMtxPlain);
    _Cnd_init_in_situ(&cnd);
    _Mtx_lock(&mtx);
    xtime deadline;
    xtime_after_ms(&deadline, 30);
    const long long t0 = _Query_perf_counter();
    const int rc = _Cnd_timedwait(&cnd, &mtx, &deadline);
    const long long dt = _Query_perf_counter() - t0;
    const int owns = _Mtx_current_owns(&mtx); /* the mutex is re-held on return */
    _Mtx_unlock(&mtx);
    const long long freq = _Query_perf_frequency();
    _Cnd_destroy_in_situ(&cnd);
    _Mtx_destroy_in_situ(&mtx);
    /* >= 20 ms of the 30 ms requested, measured on the DLL's own counter. */
    const int ok = rc == kThrdTimedout && owns == 1 && freq > 0 && dt >= (freq / 1000) * 20;
    if (!ok)
    {
        put("[msvcp] cond-timeout detail rc=");
        put_dec(rc);
        put(" owns=");
        put_dec(owns);
        put(" dt=");
        put_dec(dt);
        put(" freq=");
        put_dec(freq);
        put("\n");
    }
    return ok;
}

struct TimedArgs
{
    MtxStorage* mtx;
    int rc;
    long long t_create; /* just before the absolute deadline was built */
    long long t_end;    /* just after _Mtx_timedlock returned */
    long ms;
};

/* The deadline is absolute (xtime), so a late-starting worker must be timed from the moment the
 * deadline was created, not from when it reached the call. */
static int timedlock_worker(void* raw)
{
    TimedArgs* a = (TimedArgs*)raw;
    xtime deadline;
    a->t_create = _Query_perf_counter();
    xtime_after_ms(&deadline, a->ms);
    a->rc = _Mtx_timedlock(a->mtx, &deadline);
    a->t_end = _Query_perf_counter();
    if (a->rc == kThrdSuccess)
        _Mtx_unlock(a->mtx);
    return 0;
}

static int plain_lock_worker(void* raw)
{
    TimedArgs* a = (TimedArgs*)raw;
    a->rc = _Mtx_lock(a->mtx);
    if (a->rc == kThrdSuccess)
        _Mtx_unlock(a->mtx);
    return 0;
}

/* The DLL's contended marker (DuetMtxImp.state, offset 8): 0 free, 1 held, 2 held with waiters. */
static unsigned int mtx_state(MtxStorage* m)
{
    return *(volatile unsigned int*)(m->bytes + 8);
}

static int test_mtx_timedlock()
{
    static MtxStorage mtx;
    _Mtx_init_in_situ(&mtx, kMtxPlain);
    const long long freq = _Query_perf_frequency();
    const long long ms = freq / 1000;
    int ok = freq > 0;
    xtime nap;
    ThrdT t;

    /* Wake before the deadline: the waiter (5 s) must mark the mutex contended, then be woken by
     * the holder's unlock and return long before its deadline. A lost wakeup sleeps the waiter to
     * its deadline, so "returned within the first half of the time left at unlock" separates the
     * two cases with seconds of margin; a fixed 200 ms bound failed at ~205 ms on a loaded host. */
    _Mtx_lock(&mtx);
    const long wake_deadline_ms = 5000;
    TimedArgs wake = {&mtx, -1, 0, 0, wake_deadline_ms};
    ok &= _Thrd_start(&t, timedlock_worker, &wake) == kThrdSuccess;
    int contended = 0;
    for (int i = 0; i < 400 && !contended; ++i)
    {
        contended = mtx_state(&mtx) == 2;
        if (!contended)
        {
            xtime_after_ms(&nap, 1);
            _Thrd_sleep(&nap);
        }
    }
    ok &= contended;
    xtime_after_ms(&nap, 20);
    _Thrd_sleep(&nap); /* the waiter is asleep on the address now */
    const long long t_unlock = _Query_perf_counter();
    _Mtx_unlock(&mtx);
    ok &= _Thrd_join(t, 0) == kThrdSuccess;
    ok &= wake.rc == kThrdSuccess;
    const long long wake_left_at_unlock = wake.t_create + ms * wake_deadline_ms - t_unlock;
    ok &= wake.t_end - t_unlock < wake_left_at_unlock / 2;

    /* Expiry: a worker waits 40 ms on a mutex this thread keeps held and must not give up early. */
    _Mtx_lock(&mtx);
    TimedArgs expire = {&mtx, -1, 0, 0, 40};
    ok &= _Thrd_start(&t, timedlock_worker, &expire) == kThrdSuccess;
    ok &= _Thrd_join(t, 0) == kThrdSuccess;
    ok &= expire.rc == kThrdTimedout;
    ok &= expire.t_end - expire.t_create >= ms * 36;
    _Mtx_unlock(&mtx);

    /* Three threads, a smoke of the path only: this thread holds; B sleeps in _Mtx_lock and A in
     * _Mtx_timedlock (30 ms); this thread unlocks, retakes on the fast path and holds past A's
     * deadline, then unlocks. It cannot detect the lost wakeup the timedlock ordering closes:
     * SYS_WAKE_BY_ADDRESS wakes every waiter in the bucket, so B is always woken alongside A. The
     * deterministic proof is tests/host/test_b1m_msvcp140_mtx_timedlock.c (strict single-wake). */
    _Mtx_lock(&mtx);
    TimedArgs tb = {&mtx, -1, 0, 0, 0};
    ok &= _Thrd_start(&t, plain_lock_worker, &tb) == kThrdSuccess;
    TimedArgs ta = {&mtx, -1, 0, 0, 30};
    ThrdT t2;
    ok &= _Thrd_start(&t2, timedlock_worker, &ta) == kThrdSuccess;
    xtime_after_ms(&nap, 10);
    _Thrd_sleep(&nap);
    _Mtx_unlock(&mtx);
    _Mtx_lock(&mtx); /* fast-path locker retakes before A's deadline */
    xtime_after_ms(&nap, 50);
    _Thrd_sleep(&nap); /* A's deadline passes while this thread holds */
    _Mtx_unlock(&mtx);
    ok &= _Thrd_join(t2, 0) == kThrdSuccess;
    ok &= _Thrd_join(t, 0) == kThrdSuccess;
    ok &= tb.rc == kThrdSuccess;

    /* Uncontended: succeeds at once, and the mutex is then owned. */
    xtime far;
    xtime_after_ms(&far, 100);
    ok &= _Mtx_timedlock(&mtx, &far) == kThrdSuccess;
    ok &= _Mtx_current_owns(&mtx) == 1;
    _Mtx_unlock(&mtx);
    _Mtx_destroy_in_situ(&mtx);
    if (!ok)
    {
        put("[msvcp] mtx-timedlock detail contended=");
        put_dec(contended);
        put(" wake rc=");
        put_dec(wake.rc);
        put(" after-unlock=");
        put_dec(wake.t_end - t_unlock);
        put(" expire rc=");
        put_dec(expire.rc);
        put(" dt=");
        put_dec(expire.t_end - expire.t_create);
        put("\n");
    }
    return ok;
}

static int test_thrd_sleep()
{
    xtime nap;
    xtime_after_ms(&nap, 25);
    const long long t0 = _Query_perf_counter();
    _Thrd_sleep(&nap);
    const long long dt = _Query_perf_counter() - t0;
    const long long freq = _Query_perf_frequency();
    return freq > 0 && dt >= (freq / 1000) * 15 && _Thrd_hardware_concurrency() >= 1;
}

static int g_lockit_counter = 0;

static int lockit_worker(void*)
{
    for (int i = 0; i < 1000; ++i)
    {
        std::_Lockit outer(2);
        std::_Lockit inner(2); /* the STL nests these: they must be recursive */
        int v = g_lockit_counter;
        g_lockit_counter = v + 1;
    }
    return 0;
}

static int test_lockit()
{
    g_lockit_counter = 0;
    ThrdT t[2];
    int started = 0;
    for (int i = 0; i < 2; ++i)
    {
        if (_Thrd_start(&t[i], lockit_worker, 0) == kThrdSuccess)
            ++started;
    }
    int ok = (started == 2);
    for (int i = 0; i < started; ++i)
        ok &= _Thrd_join(t[i], 0) == kThrdSuccess;
    return ok && g_lockit_counter == 2000;
}

static int test_x_out_of_range()
{
    try
    {
        std::_Xout_of_range("abc");
    }
    catch (const std::out_of_range& e)
    {
        return str_eq(e.what(), "abc");
    }
    return 0;
}

static int test_x_length_error()
{
    try
    {
        std::_Xlength_error("len");
    }
    catch (const std::exception& e) /* base of length_error -> logic_error -> exception */
    {
        return str_eq(e.what(), "len");
    }
    return 0;
}

static int test_x_invalid_argument()
{
    try
    {
        std::_Xinvalid_argument("arg");
    }
    catch (const std::logic_error& e)
    {
        return str_eq(e.what(), "arg");
    }
    return 0;
}

static int test_x_runtime_error()
{
    try
    {
        std::_Xruntime_error("rt");
    }
    catch (const std::runtime_error& e)
    {
        return str_eq(e.what(), "rt");
    }
    return 0;
}

static int test_x_overflow_error()
{
    try
    {
        std::_Xoverflow_error("ovf");
    }
    catch (const std::runtime_error& e) /* base of overflow_error */
    {
        return str_eq(e.what(), "ovf");
    }
    return 0;
}

static int test_x_bad_alloc()
{
    try
    {
        std::_Xbad_alloc();
    }
    catch (const std::bad_alloc& e)
    {
        return str_eq(e.what(), "bad allocation");
    }
    return 0;
}

static int test_x_bad_function_call()
{
    try
    {
        std::_Xbad_function_call();
    }
    catch (const std::exception& e)
    {
        return str_eq(e.what(), "bad function call");
    }
    return 0;
}

static int test_x_catch_all()
{
    try
    {
        std::_Xbad_alloc();
    }
    catch (...)
    {
        return 1;
    }
    return 0;
}

static int test_x_catch_by_value()
{
    try
    {
        std::_Xruntime_error("by-value");
    }
    catch (std::exception e) /* copy-constructed via the DLL's CatchableType copy function */
    {
        return str_eq(e.what(), "by-value");
    }
    return 0;
}

static int g_guard_ran = 0;

struct Guard
{
    ~Guard() { g_guard_ran = 1; }
};

static void throws_through_guard()
{
    Guard g;
    std::_Xout_of_range("unwind");
    (void)g;
}

static int test_x_unwind_dtor()
{
    g_guard_ran = 0;
    try
    {
        throws_through_guard();
    }
    catch (const std::out_of_range&)
    {
        return g_guard_ran;
    }
    return 0;
}

static int test_x_regex_error()
{
    int ok = 0;
    try
    {
        std::_Xregex_error(std::regex_constants::error_brack);
    }
    catch (const std::regex_error&)
    {
        ok = 1;
    }
    int base = 0;
    try
    {
        std::_Xregex_error(std::regex_constants::error_ctype);
    }
    catch (const std::runtime_error&)
    {
        base = 1;
    }
    return ok && base;
}

/* Run `thrower`, check that it throws std::system_error with `want_errc`,
 * generic_category(), and `want_what`, and also matches runtime_error / exception. */
static bool system_error_matches(void (*thrower)(int), int code, int want_errc, const char* want_what)
{
    int caught_se = 0;
    try
    {
        thrower(code);
    }
    catch (const std::system_error& e)
    {
        caught_se = (e.code().value() == want_errc) && (e.code().category() == std::generic_category()) &&
                    str_eq(e.code().category().name(), "generic") && str_eq(e.what(), want_what);
    }
    int caught_base = 0;
    try
    {
        thrower(code);
    }
    catch (const std::runtime_error& e)
    {
        caught_base = str_eq(e.what(), want_what);
    }
    return caught_se && caught_base;
}

static void call_cpp_error(int code)
{
    std::_Throw_Cpp_error(code);
}

static void call_c_error(int code)
{
    std::_Throw_C_error(code);
}

static int test_throw_errors()
{
    /* _Throw_Cpp_error takes MSVC's own codes (xthreads.h / thread0.cpp) and throws
     * std::system_error(codes[code], generic_category(), msgs[code]). */
    int ok = system_error_matches(call_cpp_error, 0, 16, "device or resource busy: device or resource busy");
    ok &= system_error_matches(call_cpp_error, 1, 22, "invalid argument: invalid argument");
    ok &= system_error_matches(call_cpp_error, 3, 12, "not enough memory: not enough memory");
    ok &= system_error_matches(call_cpp_error, 5, 36, "resource deadlock would occur: resource deadlock would occur");
    ok &= system_error_matches(call_cpp_error, 6, 11, "resource unavailable try again: resource unavailable try again");
    /* _Throw_C_error maps _Thrd_* results into the same std::system_error hierarchy. */
    ok &= system_error_matches(call_c_error, 1, 11, "resource unavailable try again: resource unavailable try again");
    ok &= system_error_matches(call_c_error, 2, 11, "resource unavailable try again: resource unavailable try again");
    ok &= system_error_matches(call_c_error, 3, 16, "device or resource busy: device or resource busy");
    ok &= system_error_matches(call_c_error, 4, 22, "invalid argument: invalid argument");

    /* Catch-by-value must copy the 40-byte std::system_error including error_code. */
    int by_val = 0;
    try
    {
        std::_Throw_C_error(3);
    }
    catch (std::system_error e)
    {
        by_val = (e.code().value() == 16) && (e.code().category() == std::generic_category());
    }
    ok &= by_val;
    return ok;
}

static int test_system_error_cats()
{
    const std::error_category& gen = std::generic_category();
    const std::error_category& sys = std::system_category();
    int ok = str_eq(gen.name(), "generic");
    ok &= str_eq(sys.name(), "system");
    ok &= (gen == std::generic_category());
    ok &= (sys == std::system_category());
    ok &= (gen != sys);

    ok &= str_eq(std::_Syserror_map(22), "invalid argument");
    ok &= str_eq(std::_Syserror_map(99999), "unknown error");
    ok &= (std::_Winerror_map(2) == 2);
    ok &= (std::_Winerror_map(5) == 13);
    ok &= (std::_Winerror_map(10061) == 107);
    ok &= (std::_Winerror_map(99999) == 0);

    char msg[64];
    unsigned long n = std::_Winerror_message(2, msg, sizeof(msg));
    ok &= (n == 42UL) && str_eq(msg, "The system cannot find the file specified.");

    std::error_condition c = sys.default_error_condition(5); /* ERROR_ACCESS_DENIED -> EACCES (13) */
    ok &= (c.value() == 13) && (c.category() == gen);
    ok &= sys.equivalent(5, std::error_condition(13, gen));
    ok &= !sys.equivalent(5, std::error_condition(22, gen));
    ok &= gen.equivalent(std::error_code(22, gen), 22);
    ok &= !sys.equivalent(std::error_code(22, gen), 22);
    return ok;
}

static std::ios_base& manip_hex(std::ios_base& s)
{
    s.setf(std::ios_base::hex, std::ios_base::basefield);
    return s;
}

static std::ios_base& manip_oct(std::ios_base& s)
{
    s.setf(std::ios_base::oct, std::ios_base::basefield);
    return s;
}

struct MemBuf : public std::basic_streambuf<char>
{
    MemBuf(char* beg, char* end) { setg(beg, beg, end); }
};

struct MemIStream : public std::basic_istream<char>
{
    explicit MemIStream(std::basic_streambuf<char>* sb) : std::basic_istream<char>(sb, false) {}
};

static int test_istream_numbers()
{
    char text[] = "0x1A deadbeef 0755 0x2A 0755 42 1.5e3 -2.5E-2";
    int len = 0;
    while (text[len])
        ++len;

    MemBuf sb(text, text + len);
    MemIStream is(&sb);

    int i = 0;
    unsigned int u = 0;
    double d1 = 0.0;
    double d2 = 0.0;

    int ok = 1;
    is >> manip_hex >> i >> u;
    ok &= (i == 0x1A) && (u == 0xDEADBEEFu) && !is.fail();

    is >> manip_oct >> i;
    ok &= (i == 0755) && !is.fail();

    is.unsetf(std::ios_base::basefield); /* basefield == 0 -> auto-detect 0x / 0 / dec */
    int a = 0;
    int b = 0;
    int c = 0;
    is >> a >> b >> c;
    ok &= (a == 0x2A) && (b == 0755) && (c == 42) && !is.fail();

    is >> d1 >> d2;
    ok &= (d1 == 1500.0) && (d2 > -0.025001 && d2 < -0.024999) && !is.fail();
    return ok;
}

static int test_eptr_extra()
{
    unsigned long long ep[2];
    unsigned long long other[2];
    unsigned long long none[2];
    unsigned long long made[2];
    __ExceptionPtrCreate(none);
    __ExceptionPtrCreate(other);
    int ok = 1;

    try
    {
        std::_Xout_of_range("extra");
    }
    catch (...)
    {
        __ExceptionPtrCurrentException(ep);
        /* make_exception_ptr path: the in-flight record's object + ThrowInfo (info[1], info[2]). */
        const char* rec = (const char*)*__current_exception();
        const unsigned long long* info = (const unsigned long long*)(rec + 32);
        __ExceptionPtrCopyException(made, (const void*)info[1], (const void*)info[2]);
    }

    __ExceptionPtrAssign(other, ep);
    ok &= __ExceptionPtrCompare(other, ep);
    __ExceptionPtrAssign(other, other); /* self-assign keeps the block alive */
    ok &= __ExceptionPtrCompare(other, ep);

    __ExceptionPtrSwap(other, none); /* other <- null, none <- ep */
    ok &= !__ExceptionPtrToBool(other);
    ok &= __ExceptionPtrCompare(none, ep);
    __ExceptionPtrSwap(other, none);
    ok &= __ExceptionPtrCompare(other, ep);

    ok &= __ExceptionPtrToBool(made);
    int caught = 0;
    try
    {
        __ExceptionPtrRethrow(made);
    }
    catch (const std::out_of_range& e)
    {
        caught = str_eq(e.what(), "extra");
    }
    ok &= caught;

    __ExceptionPtrDestroy(ep);
    int after = 0;
    try
    {
        __ExceptionPtrRethrow(other); /* the assigned copy outlives the original */
    }
    catch (const std::logic_error& e)
    {
        after = str_eq(e.what(), "extra");
    }
    ok &= after;
    __ExceptionPtrDestroy(other);
    __ExceptionPtrDestroy(made);
    __ExceptionPtrDestroy(none);
    return ok;
}

static int test_eptr_roundtrip()
{
    unsigned long long ep[2];
    unsigned long long copy[2];
    unsigned long long null_ep[2];
    __ExceptionPtrCreate(null_ep);
    int ok = !__ExceptionPtrToBool(null_ep);

    try
    {
        std::_Xlength_error("captured");
    }
    catch (...)
    {
        __ExceptionPtrCurrentException(ep);
    }
    ok &= __ExceptionPtrToBool(ep);
    __ExceptionPtrCopy(copy, ep);
    ok &= __ExceptionPtrCompare(ep, copy);
    ok &= !__ExceptionPtrCompare(ep, null_ep);

    /* The same exception_ptr can be rethrown more than once. */
    for (int i = 0; i < 2; ++i)
    {
        int caught = 0;
        try
        {
            __ExceptionPtrRethrow(ep);
        }
        catch (const std::length_error& e)
        {
            caught = str_eq(e.what(), "captured");
        }
        ok &= caught;
    }
    __ExceptionPtrDestroy(ep);
    ok &= !__ExceptionPtrToBool(ep);
    /* The copy still owns the exception after the original is gone. */
    int copy_caught = 0;
    try
    {
        __ExceptionPtrRethrow(copy);
    }
    catch (const std::logic_error& e)
    {
        copy_caught = str_eq(e.what(), "captured");
    }
    ok &= copy_caught;
    __ExceptionPtrDestroy(copy);
    return ok;
}

/* Every insertion returns the stream it was called on; the text itself is asserted by the smoke profile. */
template <unsigned N> static bool cout_lit(const char (&s)[N])
{
    return &std::cout.write(s, N - 1) == &std::cout;
}

static int test_cout_text()
{
    return cout_lit("[msvcp] cout-text: hello from std::cout\n");
}

static int test_cout_numbers()
{
    int ok = cout_lit("[msvcp] cout-numbers: ");
    ok &= &(std::cout << -2718281) == &std::cout;
    ok &= cout_lit(" ");
    ok &= &(std::cout << 3141592) == &std::cout;
    ok &= cout_lit(" ");
    ok &= &(std::cout << 3000000013u) == &std::cout;
    ok &= cout_lit(" ");
    ok &= &(std::cout << -5000000017LL) == &std::cout;
    ok &= cout_lit(" ");
    ok &= &(std::cout << 18446744073709551611ULL) == &std::cout;
    ok &= cout_lit(" ");
    ok &= &(std::cout << 27182.8125) == &std::cout;
    ok &= cout_lit("\n");
    ok &= &std::cout.flush() == &std::cout;
    return ok;
}

static int g_all_ok = 1;

static void report(const char* pass_line, const char* fail_line, int ok)
{
    put(ok ? pass_line : fail_line);
    g_all_ok &= ok;
}

extern "C" int mainCRTStartup(void)
{
    report("[msvcp] mutex-lock: PASS\n", "[msvcp] mutex-lock: FAIL\n", test_mutex_lock());
    report("[msvcp] mutex-threads: PASS\n", "[msvcp] mutex-threads: FAIL\n", test_mutex_threads());
    report("[msvcp] cond-handshake: PASS\n", "[msvcp] cond-handshake: FAIL\n", test_cond_handshake());
    report("[msvcp] at-thread-exit: PASS\n", "[msvcp] at-thread-exit: FAIL\n", test_at_thread_exit());
    report("[msvcp] cond-timeout: PASS\n", "[msvcp] cond-timeout: FAIL\n", test_cond_timeout());
    report("[msvcp] mtx-timedlock: PASS\n", "[msvcp] mtx-timedlock: FAIL\n", test_mtx_timedlock());
    report("[msvcp] thrd-sleep: PASS\n", "[msvcp] thrd-sleep: FAIL\n", test_thrd_sleep());
    report("[msvcp] lockit: PASS\n", "[msvcp] lockit: FAIL\n", test_lockit());
    report("[msvcp] x-out-of-range: PASS\n", "[msvcp] x-out-of-range: FAIL\n", test_x_out_of_range());
    report("[msvcp] x-length-error: PASS\n", "[msvcp] x-length-error: FAIL\n", test_x_length_error());
    report("[msvcp] x-invalid-arg: PASS\n", "[msvcp] x-invalid-arg: FAIL\n", test_x_invalid_argument());
    report("[msvcp] x-runtime-error: PASS\n", "[msvcp] x-runtime-error: FAIL\n", test_x_runtime_error());
    report("[msvcp] x-overflow-error: PASS\n", "[msvcp] x-overflow-error: FAIL\n", test_x_overflow_error());
    report("[msvcp] x-bad-alloc: PASS\n", "[msvcp] x-bad-alloc: FAIL\n", test_x_bad_alloc());
    report("[msvcp] x-bad-function: PASS\n", "[msvcp] x-bad-function: FAIL\n", test_x_bad_function_call());
    report("[msvcp] x-catch-all: PASS\n", "[msvcp] x-catch-all: FAIL\n", test_x_catch_all());
    report("[msvcp] x-catch-by-value: PASS\n", "[msvcp] x-catch-by-value: FAIL\n", test_x_catch_by_value());
    report("[msvcp] x-unwind-dtor: PASS\n", "[msvcp] x-unwind-dtor: FAIL\n", test_x_unwind_dtor());
    report("[msvcp] x-regex-error: PASS\n", "[msvcp] x-regex-error: FAIL\n", test_x_regex_error());
    report("[msvcp] throw-errors: PASS\n", "[msvcp] throw-errors: FAIL\n", test_throw_errors());
    report("[msvcp] system-error-cats: PASS\n", "[msvcp] system-error-cats: FAIL\n", test_system_error_cats());
    report("[msvcp] istream-numbers: PASS\n", "[msvcp] istream-numbers: FAIL\n", test_istream_numbers());
    report("[msvcp] eptr-roundtrip: PASS\n", "[msvcp] eptr-roundtrip: FAIL\n", test_eptr_roundtrip());
    report("[msvcp] eptr-extra: PASS\n", "[msvcp] eptr-extra: FAIL\n", test_eptr_extra());
    report("[msvcp] cout-text: PASS\n", "[msvcp] cout-text: FAIL\n", test_cout_text());
    report("[msvcp] cout-numbers: PASS\n", "[msvcp] cout-numbers: FAIL\n", test_cout_numbers());

    if (g_all_ok)
    {
        put("[msvcp] RESULT PASS\n");
        ExitProcess(0);
    }
    put("[msvcp] RESULT FAIL\n");
    ExitProcess(1);
    return 0;
}
