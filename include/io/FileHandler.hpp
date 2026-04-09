#pragma once 
#include <string>
#include <iostream>
#include "cipher/Vigenere.hpp"

namespace io {
  
  class FileHandler{
    
    public: 
      static bool processStream(std::istream& in,
                                std::ostream& out, 
                                const cipher::Vigenere& cipherObj, 
                                bool isEncrypt);

      static bool processFiles(const std::string& inputPath,
                               const std::string& outputPath,
                               const cipher::Vigenere& cipherObj,
                               bool isEncrypt);

      static std::string readAll(std::istream& in);

      static std::string readAll(const std::string& inputPath);
  };

} // namespace io
