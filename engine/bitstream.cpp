#include <algorithm>

#include "bitstream.h"

bitstream::bitstream(const uint8_t* data, size_t size) :
     data_(data)
   , size_(data ? size : 0) {

}

bool bitstream::get_bits(size_t size, unsigned& bits) {
  if (data_ == nullptr || size > 32)
    return false; // throw??
  if ((offset_ + size) > (size_ << 3))
    return false; // throw??
  
  size_t byte;
  size_t offset;
  unsigned value = 0;
  
  for (int bit = static_cast<int>(offset_); bit < (offset_ + size); bit++) {
    value <<= 1;
    byte = (bit >> 3);
    offset = 7 - (bit & 0x7);
    value |= ((data_[byte] & (1 << offset)) ? 1 : 0);
  }
  bits = value;
  offset_ += size;
  return true;
}
