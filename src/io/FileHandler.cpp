#include "io/FileHandler.hpp"
#include <fstream>
#include <iostream>


namespace io {
  bool FileHandler::processStream(std::istream& in, std::ostream& out, const cipher::Vigenere& cipherObj, bool isEncrypt){
    if(!in || !out){
      return false; 
    }

    std::string buffer;
    char c; 

    while(in.get(c)){
      buffer += c; 

      if(c == '\n' || buffer.size() >= 1024) {
        std::string processed = isEncrypt ? cipherObj.encrypt(buffer) : cipherObj.decrypt(buffer);
        out << processed;
        buffer.clear();
      }
    }

    if(!buffer.empty()){
      std::string processed = isEncrypt ? cipherObj.encrypt(buffer) : cipherObj.decrypt(buffer);
      out << processed; 
    }

    return true;
  }

  bool FileHandler::processFiles(const std::string& inputPath, const std::string& outputPath, const cipher::Vigenere& cipherObj, bool isEncrypt){
    std::ifstream inFile(inputPath);
    if(!inFile.is_open()){
      std::cerr << "Error: could not open input file: " << inputPath << "\n";
      return false; 
    }

    std::ofstream outFile(outputPath);
    if(!outFile.is_open()){
      std::cerr << "Error: could not open output file: " << outputPath << "\n";
      return false; 
    }
    
    return processStream(inFile, outFile, cipherObj, isEncrypt);
  }

  std::string FileHandler::readAll(std::istream& in){
    std::string content;
    char c; 

    while(in.get(c)){
      content += c; 
    }

    return content;
  }

  std::string FileHandler::readAll(const std::string& inputPath){
    std::ifstream inFile(inputPath);
    if(!inFile.is_open()){
      std::cerr << "Error: could not open input file: " << inputPath << "\n";
      return ""; 
    }

    return readAll(inFile);
  }
} // namespace io
