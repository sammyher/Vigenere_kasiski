#include <iostream>
#include <string>
#include "cipher/Vigenere.hpp"
#include "io/FileHandler.hpp"
#include "cipher/Kasiski.hpp"
#include "cipher/FTable.hpp"

void printUsage() {
  std::cout << "Usage: cipher [command] [options]\n\n"
            << "Commands:\n"
            << "   vig                      Use Vigenere cipher\n"
            << "   kasiski                  Use Kasiski examination\n"
            << "   ftable                   Use ftable analysis\n"
            << "Vigenere Options:\n"
            << "   -e, --encrypt            Encrypt the input\n"
            << "   -d, --decrypt            Decrypt the input\n"
            << "   -k  --key <key>          Specify the key for Vigenere cipher\n"
            << "   -i, --input <file>       Specify input file (default: stdin)\n"
            << "   -o, --output <file>      Specify output file (default: stdout)\n"
            << "Ftable Options:\n"
            << "   -i, --input <file>       Specify input file (default: stdin)\n"
            << "   -l  --length <number>    Specify the key length\n"
            << "   -c  --crack              Attempt to creack the key\n"
            << "Kasiski Options:\n"
            << "   -i, --input <file>       Specify input file (default: stdin)\n"
            << "   -m  --minimum <length>   Minimum sequence length for Kasiski examination (default: 3)\n"
            << "   -a  --auto               Attempt to automatically crack the key for all found lengths\n";
}


int main(int argc, char* argv[]){
  std::vector<std::string> args(argv + 1, argv + argc);

  if(args.empty() || args[0] == "-h" || args[0] == "--help") {
    printUsage();
    return 0;
  }

  std::string command = args[0];

  if(command == "vig"){
    bool isEncrypt = true;
    std::string key;
    std::string inputFile;
    std::string outputFile;

    for(size_t i = 1; i < args.size(); i++){
      if(args[i] == "-d" || args[i] == "--decrypt"){
        isEncrypt = false;
      }
      else if(args[i] == "-e" || args[i] == "--encrypt"){
        isEncrypt = true;
      }
      else if(args[i] == "-k" || args[i] == "--key"){
        key = args[++i];
      }
      else if(args[i] == "-i" || args[i] == "--input"){
        inputFile = args[++i];
      }
      else if(args[i] == "-o" || args[i] == "--output"){
        outputFile = args[++i];
      }
    }

    if(key.empty()){
      std::cerr << "Error: key is required for Vigenere cipher\n";
      return 1; 
    }

    try{
      cipher::Vigenere myCipher(key);

      bool success;

      if(!inputFile.empty() && !outputFile.empty()){
        success = io::FileHandler::processFiles(inputFile, outputFile, myCipher, isEncrypt);
      }
      else{
        success = io::FileHandler::processStream(std::cin, std::cout, myCipher, isEncrypt);
      }

      return success ? 0 : 1;
    }catch (const std::exception& e){
    std::cerr << "Error: " << e.what() << "\n";
    return 1;
    }
  }
  else if(command == "kasiski"){
     int minLength = 3;
     std::string inputFile;
     bool doAuto = false;

     for(size_t i = 1; i < args.size(); i++){
       if(args[i] == "-m" || args[i] == "--minimum"){
         minLength = std::stoi(args[++i]);
       }
       else if(args[i] == "-i" || args[i] == "--input"){
         inputFile = args[++i];
       }
       else if(args[i] == "-a" || args[i] == "--auto"){
         doAuto = true;
       }
     }

     std::string ciphertext;
     if(!inputFile.empty()){
       ciphertext = io::FileHandler::readAll(inputFile);

       if(ciphertext.empty()){
         std::cerr << "Error: no input provided for Kasiski examination.\n";
         return 1;
       }
     }
     else{
       ciphertext = io::FileHandler::readAll(std::cin);
     }

     auto results = cipher::Kasiski::findSequence(ciphertext, minLength);

     if(results.empty()){
       std::cout << "No repeated sequences found with minimum length of " << minLength << "\n";
       return 0;
     }

     auto sortedResults = cipher::Kasiski::sortResults(results);
     if(doAuto){
       cipher::Kasiski::runAutomatedCrack(ciphertext, sortedResults);
     }
     else{
      cipher::Kasiski::printResults(sortedResults);
     }

     return 0;
  }
  else if(command == "ftable"){
    int keyLength = 1;
    std::string inputFile;
    bool crack = false;

    for(size_t i =1; i < args.size(); i++){
      if(args[i] == "-l" || args[i] == "--length"){
        keyLength = std::stoi(args[++i]);
      }
      else if(args[i] == "-i" || args[i] == "--input") { 
        inputFile = args[++i];
      }
      else if(args[i] == "-c" || args[i] == "--crack"){
        crack = true; 
      }
    }
    
    if(keyLength <= 0){
        std::cerr << "Error: Key lengths must be greater than 0. \n";
        return 1;
    }

    std::string ciphertext;
    if(!inputFile.empty()){
      ciphertext = io::FileHandler::readAll(inputFile);
      if(ciphertext.empty()){
        return 1;
      }
    }
    else{
      ciphertext = io::FileHandler::readAll(std::cin);
    }

    if(ciphertext.empty()){
      std::cout <<"Error: No input provided for Frequency Analysis. \n";
      return 1;
    }

    cipher::FTable::runAnalysis(ciphertext, keyLength, crack);
    
    return 0;
  }
  else{
    std::cerr << "Error: unknown command: " << command << "\n";
    printUsage();
    return 1;
  }

  return 0;
}
