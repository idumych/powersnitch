#include "Address.h"

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>
#include <cstring>

namespace ps {

IpKey
IpKey::FromV4(uint32_t hostOrder)
{
	IpKey k;
	k.lo = 0x0000FFFF00000000ULL | hostOrder;
	return k;
}


IpKey
IpKey::FromV4Bytes(const uint8_t* b)
{
	return FromV4((uint32_t)b[0] << 24 | (uint32_t)b[1] << 16
		| (uint32_t)b[2] << 8 | b[3]);
}


IpKey
IpKey::FromV6Bytes(const uint8_t* b)
{
	IpKey k;
	for (int i = 0; i < 8; i++) {
		k.hi = k.hi << 8 | b[i];
		k.lo = k.lo << 8 | b[i + 8];
	}
	return k;
}


bool
IpKey::Parse(const std::string& text, IpKey& out)
{
	std::string t = Trim(text);
	uint8_t buffer[16];
	if (inet_pton(AF_INET, t.c_str(), buffer) == 1) {
		out = FromV4Bytes(buffer);
		return true;
	}
	if (inet_pton(AF_INET6, t.c_str(), buffer) == 1) {
		out = FromV6Bytes(buffer);
		return true;
	}
	return false;
}


std::string
IpKey::ToString() const
{
	char text[INET6_ADDRSTRLEN];
	uint8_t b[16];
	for (int i = 0; i < 8; i++) {
		b[i] = hi >> (56 - 8 * i);
		b[i + 8] = lo >> (56 - 8 * i);
	}
	if (IsV4())
		inet_ntop(AF_INET, b + 12, text, sizeof(text));
	else
		inet_ntop(AF_INET6, b, text, sizeof(text));
	return text;
}


bool
AddressRange::Parse(const std::string& input, AddressRange& out)
{
	std::string text = Trim(input);
	size_t dash = text.find('-');
	if (dash != std::string::npos && dash > 0) {
		IpKey a, b;
		if (!IpKey::Parse(text.substr(0, dash), a)
			|| !IpKey::Parse(text.substr(dash + 1), b))
			return false;
		out = b < a ? AddressRange{b, a} : AddressRange{a, b};
		return true;
	}
	size_t slash = text.find('/');
	if (slash != std::string::npos && slash > 0) {
		IpKey k;
		if (!IpKey::Parse(text.substr(0, slash), k))
			return false;
		std::string lengthText = text.substr(slash + 1);
		if (lengthText.empty() || lengthText.size() > 3
			|| !std::all_of(lengthText.begin(), lengthText.end(), ::isdigit))
			return false;
		const int length = std::stoi(lengthText);
		const bool v4 = k.IsV4() && text.find(':') == std::string::npos;
		if (length > (v4 ? 32 : 128))
			return false;
		const int p = v4 ? length + 96 : length;
		const uint64_t maskHi = p >= 64 ? ~0ULL : p == 0 ? 0 : ~0ULL << (64 - p);
		const uint64_t maskLo = p <= 64 ? 0 : p == 128 ? ~0ULL : ~0ULL << (128 - p);
		out.from = IpKey{k.hi & maskHi, k.lo & maskLo};
		out.to = IpKey{k.hi | ~maskHi, k.lo | ~maskLo};
		return true;
	}
	IpKey single;
	if (!IpKey::Parse(text, single))
		return false;
	out = AddressRange{single, single};
	return true;
}


bool
AddressRange::IsLocal(const IpKey& a)
{
	static const std::vector<AddressRange> kLocal = [] {
		std::vector<AddressRange> list;
		for (const char* t : {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
				"169.254.0.0/16", "224.0.0.0/4", "255.255.255.255", "fe80::/10",
				"fc00::/7", "ff00::/8"}) {
			AddressRange r;
			Parse(t, r);
			list.push_back(r);
		}
		return list;
	}();
	for (const AddressRange& r : kLocal) {
		if (r.Contains(a))
			return true;
	}
	return false;
}


static bool
parse_port(const std::string& s, uint16_t& out)
{
	if (s.empty() || s.size() > 5 || !std::all_of(s.begin(), s.end(), ::isdigit))
		return false;
	const long value = std::stol(s);
	if (value > 65535)
		return false;
	out = (uint16_t)value;
	return true;
}


bool
PortSet::Parse(const std::string& input, PortSet& out)
{
	out.fRanges.clear();
	std::string text = Trim(input);
	if (text.empty() || EqualsIgnoreCase(text, "any"))
		return true;
	std::vector<std::pair<uint16_t, uint16_t>> list;
	for (const std::string& part : Split(text, ",; ")) {
		size_t d = part.find('-');
		if (d != std::string::npos && d > 0) {
			uint16_t a, b;
			if (!parse_port(part.substr(0, d), a)
				|| !parse_port(part.substr(d + 1), b) || a > b)
				return false;
			list.push_back({a, b});
		} else {
			uint16_t p;
			if (!parse_port(part, p))
				return false;
			list.push_back({p, p});
		}
	}
	out.fRanges = list;
	return true;
}


bool
PortSet::Contains(uint16_t port) const
{
	if (fRanges.empty())
		return true;
	for (const auto& r : fRanges) {
		if (port >= r.first && port <= r.second)
			return true;
	}
	return false;
}


bool
PortSet::SameAs(const PortSet& o) const
{
	auto a = fRanges, b = o.fRanges;
	std::sort(a.begin(), a.end());
	a.erase(std::unique(a.begin(), a.end()), a.end());
	std::sort(b.begin(), b.end());
	b.erase(std::unique(b.begin(), b.end()), b.end());
	return a == b;
}


std::string
Trim(const std::string& s)
{
	size_t a = 0, b = s.size();
	while (a < b && isspace((unsigned char)s[a]))
		a++;
	while (b > a && isspace((unsigned char)s[b - 1]))
		b--;
	return s.substr(a, b - a);
}


std::string
ToLower(std::string s)
{
	for (char& c : s)
		c = tolower((unsigned char)c);
	return s;
}


std::string
NormName(const std::string& s)
{
	std::string t = Trim(s);
	while (!t.empty() && t.back() == '.')
		t.pop_back();
	return ToLower(t);
}


bool
EqualsIgnoreCase(const std::string& a, const std::string& b)
{
	return a.size() == b.size() && ToLower(a) == ToLower(b);
}


std::vector<std::string>
Split(const std::string& s, const std::string& separators)
{
	std::vector<std::string> parts;
	std::string current;
	for (char c : s) {
		if (separators.find(c) != std::string::npos) {
			if (!Trim(current).empty())
				parts.push_back(Trim(current));
			current.clear();
		} else
			current += c;
	}
	if (!Trim(current).empty())
		parts.push_back(Trim(current));
	return parts;
}

}	// namespace ps
