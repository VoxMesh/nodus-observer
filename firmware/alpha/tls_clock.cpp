#include "tls_clock.h"
#include "alpha.h"
#ifdef ESP_PLATFORM
#include "manual_ota.h"
#endif

#include <stdint.h>

namespace {

bool validDate(const mbedtls_x509_time& date) {
    if (date.year < 1 || date.year > 9999 || date.mon < 1 || date.mon > 12
        || date.day < 1 || date.hour < 0 || date.hour > 23
        || date.min < 0 || date.min > 59 || date.sec < 0 || date.sec > 59) return false;
    const int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap = date.year % 4 == 0 && (date.year % 100 != 0 || date.year % 400 == 0);
    return date.day <= days[date.mon - 1] + (date.mon == 2 && leap ? 1 : 0);
}

bool utcTime(time_t now, mbedtls_x509_time& utc) {
    // Same owner-verified epoch floor as the alpha console. Bound the calendar
    // before conversion, including platforms where time_t is unsigned.
    if (now < static_cast<time_t>(1767225600)
        || static_cast<uint64_t>(now) > UINT64_C(4102444799)) return false;
    struct tm calendar{};
#ifdef _WIN32
    if (gmtime_s(&calendar, &now) != 0) return false;
#else
    if (!gmtime_r(&now, &calendar)) return false;
#endif
    if (calendar.tm_year < 126 || calendar.tm_year > 199) return false;
    utc = {calendar.tm_year + 1900, calendar.tm_mon + 1, calendar.tm_mday,
           calendar.tm_hour, calendar.tm_min, calendar.tm_sec};
    return validDate(utc);
}

int compare(const mbedtls_x509_time& left, const mbedtls_x509_time& right) {
    const int a[] = {left.year, left.mon, left.day, left.hour, left.min, left.sec};
    const int b[] = {right.year, right.mon, right.day, right.hour, right.min, right.sec};
    for (size_t index = 0; index < sizeof(a) / sizeof(a[0]); ++index) {
        if (a[index] != b[index]) return a[index] < b[index] ? -1 : 1;
    }
    return 0;
}

int check(const mbedtls_x509_time* date, time_t now, bool past) {
    mbedtls_x509_time utc{};
    if (!date || !validDate(*date) || !utcTime(now, utc)) return 1;
    const int order = compare(*date, utc);
    return past ? order < 0 : order > 0;
}

bool validationTime(bool upper, time_t& utc) {
#ifdef ESP_PLATFORM
    // esp_http_client performs the TLS handshake synchronously on the OTA worker.
    // Every certificate in the chain must cover the entire proof interval.
    if (nodus::ota::onUpdateWorker()) {
        int64_t bound;
        if (!nodus::ota::handshakeTime(upper, bound)) return false;
        utc = static_cast<time_t>(bound);
        return true;
    }
#else
    (void)upper;
#endif
    return nodus::alpha::verifiedUtcNow(utc);
}

} // namespace

namespace nodus {
namespace alpha {

int certificateTimeIsPast(const mbedtls_x509_time* date, time_t now) {
    return check(date, now, true);
}

int certificateTimeIsFuture(const mbedtls_x509_time* date, time_t now) {
    return check(date, now, false);
}

} // namespace alpha
} // namespace nodus

// The pinned SDK retains calls from its chain verifier to these two helpers,
// but its original helpers always return zero (MBEDTLS_HAVE_TIME_DATE is off).
// GNU --wrap redirects those external calls, preserving CA/signature/name checks.
extern "C" int __wrap_mbedtls_x509_time_is_past(const mbedtls_x509_time* date) {
    time_t now;
    return validationTime(true, now) ? nodus::alpha::certificateTimeIsPast(date, now) : 1;
}

extern "C" int __wrap_mbedtls_x509_time_is_future(const mbedtls_x509_time* date) {
    time_t now;
    return validationTime(false, now) ? nodus::alpha::certificateTimeIsFuture(date, now) : 1;
}
