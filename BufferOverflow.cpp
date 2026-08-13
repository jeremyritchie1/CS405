// BufferOverflow.cpp : This file contains the 'main' function. Program execution begins and ends there.
//

#include <iomanip>
#include <iostream>

int main()
{
  std::cout << "Buffer Overflow Example" << std::endl;

  // TODO: The user can type more than 20 characters and overflow the buffer, resulting in account_number being replaced -
  //  even though it is a constant and the compiler buffer overflow checks are on.
  //  You need to modify this method to prevent buffer overflow without changing the account_number
  //  variable, and its position in the declaration. It must always be directly before the variable used for input.
  //  You must notify the user if they entered too much data.

  const std::string account_number = "CharlieBrown42";
  char user_input[20];
  std::cout << "Enter a value: ";
  
  // Replaced the unbounded "std::cin >> user_input" with std::cin.getline().
  // std::cin.getline(buffer, size) is bounds aware: it will read AT MOST size - 1 characters (19 here) and always writes a
  // null terminator, so it is physically impossible for it to write outside the
  // array.
  std::cin.getline(user_input, sizeof(user_input));

  // If the user typed more characters than fit in the buffer, getline() stops early, sets the stream's failbit, and leaves the extra
  // characters sitting in the input stream.
  if (std::cin.fail())
  {
      // Recover the stream and discard the attack payload.
      // clear() resets the failbit so the stream is usable again, and ignore()
      // throws away every leftover character up to the next newline.
      std::cin.clear();
      std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

      // Tell the user their input exceeded
      // the limit. Only the first 19 characters were kept.
      std::cout << "Warning: You entered too much data. Input is limited to "
          << (sizeof(user_input) - 1) << " characters. "
          << "Your input has been truncated." << std::endl;
  }

  std::cout << "You entered: " << user_input << std::endl;
  std::cout << "Account Number = " << account_number << std::endl;
}

// Run program: Ctrl + F5 or Debug > Start Without Debugging menu
// Debug program: F5 or Debug > Start Debugging menu
