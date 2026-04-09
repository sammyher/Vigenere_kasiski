#include "cipher/vigenere.hpp"
#include <cctype>
#include <stdexcept>

namespace cipher {
  Vigenere::Vigenere(const std::string& key){
    if(key.empty()){
      throw std::invalid_argument("Key cannot be empty");
    }

    // sanitize the key
    for (char c : key){
      if(std::isalpha(c)){
        m_key += std::toupper(c);
      }
    }

    if(m_key.empty()){
      throw std::invalid_argument("key must contain at least one valid letter");
    }
  }

  char Vigenere::shiftChar(char c, char keyChar, bool encrypt) const {
    if(!std::isalpha(c)) {
      return c; 
    }

    char base = std::isupper(c) ? 'A' : 'a';

    int p = c - base;
    int k = keyChar - 'A';

    int shifted; 
    if (encrypt) {
      shifted = (p + k) % 26;
    }
    else{
      shifted = (p - k + 26) % 26;
    }

    return static_cast<char>(shifted + base);
  }

  std::string Vigenere::encrypt(const std::string& text) const{
    std::string result;
    result.reserve(text.length());
    int keyIndex = 0;

    for(char c : text) {
      if(std::isalpha(c)) {
        result += shiftChar(c, m_key[keyIndex % m_key.length()], true);
        keyIndex++;
      }
      else{
        result += c;
      }
    }

    return result;
  }

  std::string Vigenere::decrypt(const std::string& text) const{
    std::string result; 
    result.reserve(text.length());
    int keyIndex = 0; 


    for (char c : text){
      if (std::isalpha(c)) {
        result += shiftChar(c, m_key[keyIndex % m_key.length()], false);
        keyIndex++; 
      }
      else {
        result += c; 
      }
    }

    return result;
  }
  
} //namespace cipher

