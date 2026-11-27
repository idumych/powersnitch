// Addresses, address ranges and port sets, as the rules see them.
// Portable: no Haiku headers (POSIX inet_pton/ntop only).
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ps {

// An IP address as a 128-bit value; IPv4 as ::ffff:a.b.c.d.
struct IpKey {
	uint64_t hi = 0, lo = 0;

	static IpKey FromV4(uint32_t hostOrder);
	static IpKey FromV4Bytes(const uint8_t* b);
	static IpKey FromV6Bytes(const uint8_t* b);
	static bool Parse(const std::string& text, IpKey& out);

	bool IsV4() const { return hi == 0 && (lo >> 32) == 0xFFFF; }
	// 127.0.0.0/8 or ::1
	bool IsLoopback() const
	{
		return IsV4() ? ((lo >> 24) & 0xFF) == 127 : hi == 0 && lo == 1;
	}
	std::string ToString() const;

	bool operator==(const IpKey& o) const { return hi == o.hi && lo == o.lo; }
	bool operator!=(const IpKey& o) const { return !(*this == o); }
	bool operator<(const IpKey& o) const
	{
		return hi != o.hi ? hi < o.hi : lo < o.lo;
	}
};

struct IpKeyHash {
	size_t operator()(const IpKey& k) const
	{
		return std::hash<uint64_t>()(k.hi * 0x9E3779B97F4A7C15ULL ^ k.lo);
	}
};

// "1.2.3.4", "10.0.0.0/8", "fe80::/10" or "1.2.3.4-1.2.3.9".
struct AddressRange {
	IpKey from, to;

	bool Contains(const IpKey& a) const { return !(a < from) && !(to < a); }
	static bool Parse(const std::string& text, AddressRange& out);

	// Private ranges, link-local, multicast and broadcast.
	static bool IsLocal(const IpKey& a);
};

// "443", "80, 443" or "8000-8100"; empty or "any" = every port.
class PortSet {
public:
	static bool Parse(const std::string& text, PortSet& out);

	bool Any() const { return fRanges.empty(); }
	bool Contains(uint16_t port) const;
	// The same ports, however written ("443, 80" = "80,443").
	bool SameAs(const PortSet& o) const;

private:
	std::vector<std::pair<uint16_t, uint16_t>> fRanges;
};

// helpers shared by the core
std::string Trim(const std::string& s);
std::string ToLower(std::string s);
// trimmed, without a trailing dot, lower case (host and domain names)
std::string NormName(const std::string& s);
bool EqualsIgnoreCase(const std::string& a, const std::string& b);
std::vector<std::string> Split(const std::string& s, const std::string& separators);

}	// namespace ps
