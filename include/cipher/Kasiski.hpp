#pragma once 
#include <string>
#include <vector> 
#include <unordered_map>
#include <iostream>
#include <utility>

namespace cipher {

  struct SeqInfo{
    int count; 
    std::vector<size_t> positions;
    std::vector<size_t> distance;
  };

  using KasiskiResult = std::pair<std::string, SeqInfo>;

  class Kasiski {
    public: 
      static std::unordered_map<std::string, SeqInfo> findSequence(const std::string& ciphertext, int minLength = 3);
      static std::vector<KasiskiResult> sortResults(const std::unordered_map<std::string, SeqInfo>& results);
      static void printResults(const std::vector<KasiskiResult>& sortedResults, std::ostream& out = std::cout);
      static void runAutomatedCrack(const std::string& ciphertext, const std::vector<cipher::KasiskiResult>& sortedResults);

    private: 
      static std::string cleanText(const std::string& text);
  };

} // namespace cipher
