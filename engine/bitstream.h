#pragma once

#include <cstddef>
#include <cstdint>

class bitstream
{
public: bitstream(const uint8_t* data, size_t size);
public: virtual ~bitstream() {};

public: bool get_bits(size_t size, unsigned& value);
public: size_t offset() { return offset_; };
public: size_t remaining() { return ((size_ << 3) - offset_); };

private: size_t offset_ = 0;

private: const uint8_t* data_;
private: size_t size_;
};
