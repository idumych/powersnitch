#include "Dns.h"

#include <algorithm>

namespace ps {

namespace DnsReader {

static uint16_t
read16(const uint8_t* p)
{
	return (uint16_t)(p[0] << 8 | p[1]);
}


static bool
read_name(const uint8_t* m, size_t length, size_t& pos, std::string* out)
{
	size_t p = pos;
	bool jumped = false;
	for (int hops = 0; hops < 64; hops++) {
		if (p >= length)
			return false;
		const unsigned len = m[p];
		if (len == 0) {
			if (!jumped)
				pos = p + 1;
			return true;
		}
		if ((len & 0xC0) == 0xC0) {
			if (p + 1 >= length)
				return false;
			if (!jumped)
				pos = p + 2;
			jumped = true;
			p = (len & 0x3F) << 8 | m[p + 1];
			continue;
		}
		if ((len & 0xC0) != 0 || p + 1 + len > length)
			return false;
		if (out != NULL) {
			if (!out->empty())
				*out += '.';
			for (size_t i = 0; i < len; i++) {
				const uint8_t b = m[p + 1 + i];
				*out += b >= 0x21 && b < 0x7F ? (char)b : '?';
			}
			if (out->size() > 255)
				return false;
		}
		p += 1 + len;
	}
	return false;
}


bool
ParseResponse(const uint8_t* m, size_t length, std::string& name,
	std::vector<IpKey>& addresses)
{
	name.clear();
	if (length < 12 || (m[2] & 0x80) == 0 || (m[3] & 0x0F) != 0)
		return false;
	const unsigned qd = read16(m + 4), an = read16(m + 6);
	if (qd != 1 || an == 0)
		return false;
	size_t pos = 12;
	std::string queried;
	if (!read_name(m, length, pos, &queried))
		return false;
	pos += 4;
	name = ToLower(queried);
	for (unsigned i = 0; i < an; i++) {
		if (!read_name(m, length, pos, NULL) || pos + 10 > length)
			break;
		const unsigned type = read16(m + pos);
		const unsigned len = read16(m + pos + 8);
		pos += 10;
		if (pos + len > length)
			break;
		if (type == 1 && len == 4)
			addresses.push_back(IpKey::FromV4Bytes(m + pos));
		else if (type == 28 && len == 16)
			addresses.push_back(IpKey::FromV6Bytes(m + pos));
		pos += len;
	}
	return !name.empty() && !addresses.empty();
}


bool
QueryId(const uint8_t* m, size_t length, uint16_t& id)
{
	// too short, or an answer itself
	if (length < 12 || (m[2] & 0x80) != 0)
		return false;
	id = read16(m);
	return true;
}

}	// namespace DnsReader


void
HostCache::Add(const std::string& name, const std::vector<IpKey>& addresses)
{
	std::lock_guard<std::mutex> _(fLock);
	for (const IpKey& a : addresses) {
		auto found = fNames.find(a);
		if (found == fNames.end()) {
			found = fNames.emplace(a, std::vector<std::string>()).first;
			fOrder.push_back(a);
			if (fOrder.size() > kMax) {
				fNames.erase(fOrder.front());
				fOrder.pop_front();
				found = fNames.find(a);
			}
		}
		std::vector<std::string>& list = found->second;
		list.erase(std::remove(list.begin(), list.end(), name), list.end());
		list.insert(list.begin(), name);
		if (list.size() > 6)
			list.pop_back();
	}
}


std::vector<std::string>
HostCache::Lookup(const IpKey& address) const
{
	std::lock_guard<std::mutex> _(fLock);
	auto found = fNames.find(address);
	return found == fNames.end() ? std::vector<std::string>() : found->second;
}

}	// namespace ps
