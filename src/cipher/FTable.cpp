#include "cipher/FTable.hpp"
#include <cctype>
#include <iomanip>

namespace cipher{

  std::string FTable::cleanText(const std::string& text) {
    std::string cleaned;
    for (char c : text) {
        if (std::isalpha(c)) {
            cleaned += std::toupper(c);
        }
    }
    return cleaned;
  }

    std::vector<FData> FTable::analyze(const std::string& ciphertext, int keyLength){
      std::string text = cleanText(ciphertext);

      std::vector<FData> buckets(keyLength);

      if((keyLength) <= 0 || text.empty()){
        return buckets;
      }

      for(size_t i = 0; i < text.length(); i++){
        int bucketIndex = i % keyLength;
        char c = text[i];
        int letterIndex = c - 'A';

        buckets[bucketIndex].counts[letterIndex]++;
        buckets[bucketIndex].totalLetters++;
      }

      for(int b = 0; b < keyLength; b++){
        if(buckets[b].totalLetters > 0){
          for (int i = 0; i < 26; i++){
            buckets[b].Frequency[i] = (buckets[b].counts[i] * 100.0) / buckets[b].totalLetters;
          }
        }
      }

      return buckets;
    }

    void FTable::printHistogram(const std::vector<FData>& buckets, std::ostream& out){
      for(size_t b = 0; b < buckets.size(); b++){
        out << "========================================\n";
        out << "               BUCKET " << (b + 1) << "\n";
        out << "========================================\n";

        if(buckets[b].totalLetters == 0){
          out << "(Empty Bucket)\n\n";
          continue;
        }

        for(int i = 0; i < 26; i++){
          char letter = 'A' + i;
          int count = buckets[b].counts[i];
          double freq = buckets[b].Frequency[i];

          out << letter << ": " << std::setw(4) << count << " ";
          out << "(" << std::fixed << std::setprecision(1) << std::setw(4) << freq << "%)";

          int numStars = static_cast<int>(freq);
          out << std::string(numStars, '*') << "\n";
        }
        out << "\n";
      }
    }

    std::string FTable::crackKey(const std::vector<FData>& buckets){
      std::string guessedKey = "";
      for(const auto& bucket : buckets){
        double bestScore = std::numeric_limits<double>::max();
        char bestShiftChar = 'A';

        for(int shift = 0; shift < 26; ++shift){
          double currentScore = 0.0;

          for(int i = 0; i < 26; ++i){
            int cipherIndex = (i + shift) % 26; 
            double observed = bucket.Frequency[cipherIndex];
            double expected = ENGLISH_FREQUENCIES[i] * 100.0;

            if(expected > 0){
              currentScore += ((observed - expected) * (observed - expected)) / expected;
            }
          }
          if (currentScore < bestScore){
            bestScore = currentScore;
            bestShiftChar = 'A' + shift;
          }
        }

        guessedKey += bestShiftChar;
      }

      return guessedKey;
    }

    void FTable::runAnalysis(const std::string& ciphertext, int keyLength, bool crack) {
      auto buckets = analyze(ciphertext, keyLength);
      printHistogram(buckets);
      
      if (crack) {
        std::string guessedKey = crackKey(buckets);
        std::cout << "========================================\n";
        std::cout << "CHI-SQUARED ANALYSIS RESULTS\n";
        std::cout << "========================================\n";
        std::cout << "Guessed Key: " << guessedKey << "\n\n";
      }
    }
}// namespace cipher
