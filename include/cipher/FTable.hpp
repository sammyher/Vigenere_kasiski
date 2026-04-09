#pragma once 
#include <string>
#include <vector>
#include <iostream>
#include <limits>

namespace cipher {
  const std::vector<double> ENGLISH_FREQUENCIES = {
    0.08167, 0.01492, 0.02782, 0.04253, 0.12702, 0.02228, 0.02015, 0.06094, 0.06966, 0.00153, 0.00772, 0.04025, 0.02406,  // A - M
    0.06749, 0.07507, 0.01929, 0.00095, 0.05987, 0.06327, 0.09056, 0.02758, 0.00978, 0.02360, 0.00150, 0.01974, 0.00074   // N - Z
  };

  struct FData{
    int totalLetters;
    std::vector<int> counts;
    std::vector<double> Frequency;

    FData() : totalLetters(0), counts(26, 0), Frequency(26, 0.0) {}
  };

  class FTable {
    public:
      static std::vector<FData> analyze(const std::string& cipherText, int keyLength);
      static void printHistogram(const std::vector<FData>& buckets, std::ostream& out = std::cout);
      static std::string crackKey(const std::vector<FData>& buckets);
      static void runAnalysis(const std::string& ciphertext, int keyLength, bool crack);

    private:
      static std::string cleanText(const std::string& text);
  };
}// namespace cipher
