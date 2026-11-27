// A small JSON value with a reader (comments and trailing commas allowed, as
// .lsrules files in the wild have them) and an indenting writer.
#pragma once

#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace ps {

class Json {
public:
	enum Type { Null, Bool, Number, String, Array, Object };

	Json() = default;
	Json(bool b) : fType(Bool), fBool(b) {}
	Json(int n) : fType(Number), fNumber(n) {}
	Json(long long n) : fType(Number), fNumber((double)n) {}
	Json(double n) : fType(Number), fNumber(n) {}
	Json(const char* s) : fType(String), fString(s) {}
	Json(const std::string& s) : fType(String), fString(s) {}
	static Json MakeArray() { Json j; j.fType = Array; return j; }
	static Json MakeObject() { Json j; j.fType = Object; return j; }

	Type GetType() const { return fType; }
	bool IsNull() const { return fType == Null; }
	bool IsString() const { return fType == String; }
	bool IsArray() const { return fType == Array; }
	bool IsObject() const { return fType == Object; }
	bool IsBool() const { return fType == Bool; }
	bool IsNumber() const { return fType == Number; }

	bool AsBool(bool fallback = false) const
	{
		return fType == Bool ? fBool : fallback;
	}
	double AsNumber(double fallback = 0) const
	{
		return fType == Number ? fNumber : fallback;
	}
	// strings as they are; numbers and booleans as text; else ""
	std::string AsText() const;

	// arrays
	const std::vector<Json>& Items() const { return fItems; }
	void Append(Json value) { fType = Array; fItems.push_back(std::move(value)); }

	// objects: keys keep their order
	const Json& operator[](const std::string& key) const;
	void Set(const std::string& key, Json value);
	// without looking for the key (the parser: Set() per key would make big
	// objects quadratic); with a repeated key, operator[] finds the first
	void Add(std::string key, Json value)
	{
		fType = Object;
		fMembers.emplace_back(std::move(key), std::move(value));
	}
	const std::vector<std::pair<std::string, Json>>& Members() const
	{
		return fMembers;
	}

	// strings, or the strings of an array
	std::vector<std::string> Strings() const;

	static Json Parse(const std::string& text);	// throws JsonError
	std::string Write(int indent = 0) const;

private:
	void _Write(std::string& out, int indent, int depth) const;

	Type fType = Null;
	bool fBool = false;
	double fNumber = 0;
	std::string fString;
	std::vector<Json> fItems;
	std::vector<std::pair<std::string, Json>> fMembers;
};

struct JsonError : std::runtime_error {
	using std::runtime_error::runtime_error;
};

}	// namespace ps
