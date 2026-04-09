#include "cipher/Kasiski.hpp"
#include "cipher/FTable.hpp"
#include <cctype>
#include <algorithm>
#include <map>

namespace cipher{
  std::string Kasiski::cleanText(const std::string& text){
    std::string cleaned;
    for(char c : text){
      if(std::isalpha(c)){
        cleaned += std::toupper(c);
      }
    }
    return cleaned;
  }

  std::vector<KasiskiResult> Kasiski::sortResults(const std::unordered_map<std::string, SeqInfo>& results){
    std::vector<KasiskiResult> sortedResults(results.begin(), results.end());
    
    std::sort(sortedResults.begin(), sortedResults.end(), [](const KasiskiResult& a, const KasiskiResult& b){
        if(a.first.length() != b.first.length()){
          return a.first.length() > b.first.length();
        }
        if(a.second.count != b.second.count){
          return a.second.count > b.second.count;
        }
        return a.first < b.first;
    });

    return sortedResults;
  }

  void Kasiski::printResults(const std::vector<KasiskiResult>& sortedResults, std::ostream& out) {
    out << "Len\tCount\tWord\tLocations (distances)\n";
    out << "===\t=====\t====\t=====================\n";
    
    for(const auto& pair : sortedResults){
      const std::string& word = pair.first;
      const auto& info = pair.second;

      out << word.length() << "\t" << info.count << "\t" << word << "\t";

      out << info.positions[0];

      for(size_t i = 1; i < info.positions.size(); i++){
        out << " " << info.positions[i];
        out << " (" << info.distance[i-1] << ")";
      }
      out << "\n";
    }
  }
  

  std::unordered_map<std::string, SeqInfo> Kasiski::findSequence(const std::string& ciphertext, int minLength){
    std::unordered_map<std::string, SeqInfo> results;
    std::string text = cleanText(ciphertext);

    if(text.length() < static_cast<size_t>(minLength * 2)){
      return results;
    }

    size_t maxLen = text.length() / 2;
    size_t currLen = minLength;

    for(currLen; currLen <= maxLen; currLen++){
      bool foundMatches = false;
      std::unordered_map<std::string, bool> processed;

        for(size_t i = 0; i <= text.length() - currLen; i++){
          std::string substring = text.substr(i, currLen);

          if(processed[substring]){
            continue;
          }

          processed[substring] = true;

          std::vector<size_t> positions;
          size_t pos = text.find(substring, 0);

          while(pos != std::string::npos){
            positions.push_back(pos);
            pos = text.find(substring, pos + currLen);
          }

          if(positions.size() > 1){
            foundMatches = true;
            SeqInfo info;
            info.count = positions.size();
            info.positions = positions;

            for(size_t j = 1; j < positions.size(); j++){
              info.distance.push_back(positions[j] - positions[j-1]);
            }

            results[substring] = info;
          }
        }
        if(!foundMatches){
          break;
        }
    }
   return results;
  }

  void Kasiski::runAutomatedCrack(const std::string& ciphertext, const std::vector<cipher::KasiskiResult>& sortedResults){
    std::map<int, int> factorTally;

    for(const auto& result : sortedResults){
      for(size_t dist : result.second.distance){
        for(int i = 2; i <= 20; i++){
          if(dist % i == 0){
            factorTally[i]++;
          }
        }
      }
    }

    std::vector<std::pair<int, int>> sortedFactors(factorTally.begin(), factorTally.end());
    std::sort(sortedFactors.begin(), sortedFactors.end(), [](const auto& a, const auto& b){
        return a.second > b.second;
        });

    std::cout << "========================================\n";
    std::cout << " AUTOMATED KASISKI + CHI-SQUARED CRACK\n";
    std::cout << "========================================\n";


    int tests = std::min(3, static_cast<int>(sortedFactors.size()));

    if(tests == 0){
      std::cout << "Could not deduce any plausible key lengths from Kasiski distances.\n";
      return;
    }

    for(int i = 0; i < tests; ++i){
      int testLength = sortedFactors[i].first;
      std::cout << "Testing Probable Length [" << testLength << "] (Found " << sortedFactors[i].second << " times): ";
      auto buckets = cipher::FTable::analyze(ciphertext, testLength);
      std::string crackedKey = cipher::FTable::crackKey(buckets);
      std::cout << "Guessed Key = " << crackedKey << "\n";
    }
    std::cout << "\n";
  }
} // namespace cipher
