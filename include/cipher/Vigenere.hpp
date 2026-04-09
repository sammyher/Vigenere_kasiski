#pragma once 
#include <string>

namespace cipher {

  class Vigenere { 

    public:
      explicit Vigenere(const std::string& key);

      std::string encrypt(const std::string& plaintext) const;
      std::string decrypt(const std::string& ciphertext) const;

    private: 
      std::string m_key;

      char shiftChar(char c, char k, bool encrypt) const;

  };

} // namespace cipher
