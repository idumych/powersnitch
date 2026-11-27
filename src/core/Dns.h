// Host names from observed DNS answers.
#pragma once

#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "Address.h"

namespace ps {

namespace DnsReader {
	// The queried name and all A/AAAA addresses of an answer (CNAME chains
	// count for the queried name).
	bool ParseResponse(const uint8_t* message, size_t length, std::string& name,
		std::vector<IpKey>& addresses);
	// The 16-bit id of a query (not an answer); false if it isn't one.
	bool QueryId(const uint8_t* message, size_t length, uint16_t& id);
}

// Address -> names, from observed DNS answers.
class HostCache {
public:
	void Add(const std::string& name, const std::vector<IpKey>& addresses);
	std::vector<std::string> Lookup(const IpKey& address) const;

private:
	static const size_t kMax = 30000;
	mutable std::mutex fLock;
	std::unordered_map<IpKey, std::vector<std::string>, IpKeyHash> fNames;
	std::deque<IpKey> fOrder;
};

}	// namespace ps
