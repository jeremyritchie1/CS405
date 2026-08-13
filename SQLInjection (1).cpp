// SQLInjection.cpp : This file contains the 'main' function. Program execution begins and ends there.
//

#include <algorithm>
#include <iostream>
#include <locale>
#include <tuple>
#include <vector>

#include "sqlite3.h"

// DO NOT CHANGE
typedef std::tuple<std::string, std::string, std::string> user_record;
const std::string str_where = " where ";

// DO NOT CHANGE
static int callback(void* possible_vector, int argc, char** argv, char** azColName)
{
  if (possible_vector == NULL)
  { // no vector passed in, so just display the results
    for (int i = 0; i < argc; i++) 
    {
      std::cout << azColName[i] << " = " << (argv[i] ? argv[i] : "NULL") << std::endl;
    }
    std::cout << std::endl;
  }
  else
  {
    std::vector< user_record >* rows =
      static_cast<std::vector< user_record > *>(possible_vector);

    rows->push_back(std::make_tuple(argv[0], argv[1], argv[2]));
  }
  return 0;
}

// DO NOT CHANGE
bool initialize_database(sqlite3* db)
{
  char* error_message = NULL;
  std::string sql = "CREATE TABLE USERS(" \
    "ID INT PRIMARY KEY     NOT NULL," \
    "NAME           TEXT    NOT NULL," \
    "PASSWORD       TEXT    NOT NULL);";

  int result = sqlite3_exec(db, sql.c_str(), callback, NULL, &error_message);
  if (result != SQLITE_OK)
  {
    std::cout << "Failed to create USERS table. ERROR = " << error_message << std::endl;
    sqlite3_free(error_message);
    return false;
  }
  std::cout << "USERS table created." << std::endl;

  // insert some dummy data
  sql = "INSERT INTO USERS (ID, NAME, PASSWORD)" \
    "VALUES (1, 'Fred', 'Flinstone');" \
    "INSERT INTO USERS (ID, NAME, PASSWORD)" \
    "VALUES (2, 'Barney', 'Rubble');" \
    "INSERT INTO USERS (ID, NAME, PASSWORD)" \
    "VALUES (3, 'Wilma', 'Flinstone');" \
    "INSERT INTO USERS (ID, NAME, PASSWORD)" \
    "VALUES (4, 'Betty', 'Rubble');";

  result = sqlite3_exec(db, sql.c_str(), callback, NULL, &error_message);
  if (result != SQLITE_OK)
  {
    std::cout << "Data failed to insert to USERS table. ERROR = " << error_message << std::endl;
    sqlite3_free(error_message);
    return false;
  }

  return true;
}

bool run_query(sqlite3* db, const std::string& sql, std::vector< user_record >& records)
{
  // TODO: Fix this method to fail and display an error if there is a suspected SQL Injection
  //  NOTE: You cannot just flag 1=1 as an error, since 2=2 will work just as well. You need
  //  something more generic
  // 
// ADDED: Detect the "OR value=value" tautology injection pattern before the query
  // ever reaches the database. A tautology attack appends a comparison that is always
  // true (1=1, 2=2, 'hi'='hi', etc.) after an OR, forcing the WHERE clause to match
  // every row. Rather than hard-coding specific values like 1=1, this scans for the
  // generic shape OR <literal> = <literal>, where a literal is either a numeric
  // constant or a single-quoted string. If the literals on both sides of the equals
  // sign are identical, the comparison is always true and the query is rejected.

  // Work on a lowercase copy (std::string) so detection is case-insensitive.
  // std::transform with ::tolower converts the copy in place.
    std::string lowered(sql);
    std::transform(lowered.begin(), lowered.end(), lowered.begin(), ::tolower);

    // Lambda that parses a SQL literal starting at position pos. If a quoted string
    // ('...') or a numeric constant (digits, optional decimal point) begins there, it
    // returns the literal's text and advances pos past it. Otherwise it returns an
    // empty string, which means "not a literal" (e.g. a column name like ID).
    auto parse_literal = [&lowered](size_t& pos) -> std::string
        {
            if (pos >= lowered.size())
            {
                return "";
            }
            if (lowered[pos] == '\'')
            { // quoted string literal - find the closing quote
                size_t close_quote = lowered.find('\'', pos + 1);
                if (close_quote == std::string::npos)
                {
                    return ""; // unterminated quote, not a valid literal
                }
                std::string literal = lowered.substr(pos, close_quote - pos + 1);
                pos = close_quote + 1;
                return literal;
            }
            // numeric literal - consume consecutive digits and decimal points
            size_t start = pos;
            while (pos < lowered.size() && (isdigit(static_cast<unsigned char>(lowered[pos])) || lowered[pos] == '.'))
            {
                ++pos;
            }
            return (pos > start) ? lowered.substr(start, pos - start) : "";
        };

    // Lambda that advances pos past any whitespace characters.
    auto skip_spaces = [&lowered](size_t& pos)
        {
            while (pos < lowered.size() && isspace(static_cast<unsigned char>(lowered[pos])))
            {
                ++pos;
            }
        };

    // Scan every occurrence of the word "or" in the query. size_t is used for all
    // positions because that is what std::string::find returns.
    bool injection_detected = false;
    size_t pos = lowered.find("or");
    while (pos != std::string::npos && !injection_detected)
    {
        // Word-boundary check so we match the keyword OR but not letters inside words
        // like passwORd or WORD. The characters immediately before and after must not
        // be alphanumeric or underscores.
        bool boundary_before = (pos == 0) ||
            (!isalnum(static_cast<unsigned char>(lowered[pos - 1])) && lowered[pos - 1] != '_');
        bool boundary_after = (pos + 2 >= lowered.size()) ||
            (!isalnum(static_cast<unsigned char>(lowered[pos + 2])) && lowered[pos + 2] != '_');

        if (boundary_before && boundary_after)
        {
            // Try to read: OR <literal> = <literal>
            size_t cursor = pos + 2;
            skip_spaces(cursor);
            std::string left_side = parse_literal(cursor);
            if (!left_side.empty())
            {
                skip_spaces(cursor);
                if (cursor < lowered.size() && lowered[cursor] == '=')
                {
                    ++cursor;
                    skip_spaces(cursor);
                    std::string right_side = parse_literal(cursor);

                    // Both sides are literals and identical (2=2, 'hack'='hack'), so the
                    // expression is a tautology - this is a suspected injection. Note that a
                    // legitimate condition like OR ID=2 never reaches this point, because ID
                    // is a column name and parse_literal returns empty for it.
                    if (!right_side.empty() && left_side == right_side)
                    {
                        injection_detected = true;
                    }
                }
            }
        }
        pos = lowered.find("or", pos + 1);
    }

    // If an injection was detected, refuse to execute the query, report the attempt
    // to the console, and return false so no results are produced.
    if (injection_detected)
    {
        std::cout << std::endl << "*** SQL INJECTION DETECTED ***" << std::endl;
        std::cout << "Suspected tautology attack (OR value=value). Query blocked:" << std::endl;
        std::cout << "  " << sql << std::endl;
        return false;
    }
  char* error_message;
  if(sqlite3_exec(db, sql.c_str(), callback, &records, &error_message) != SQLITE_OK)
  {
    std::cout << "Data failed to be queried from USERS table. ERROR = " << error_message << std::endl;
    sqlite3_free(error_message);
    return false;
  }

  return true;
}

// DO NOT CHANGE
bool run_query_injection(sqlite3* db, const std::string& sql, std::vector< user_record >& records)
{
  std::string injectedSQL(sql);
  std::string localCopy(sql);

  // we work on the local copy because of the const
  std::transform(localCopy.begin(), localCopy.end(), localCopy.begin(), ::tolower);
  if(localCopy.find_last_of(str_where) >= 0)
  { // this sql has a where clause
    if(localCopy.back() == ';')
    { // smart SQL developer terminated with a semicolon - we can fix that!
      injectedSQL.pop_back();
    }

    switch (rand() % 4)
    {
    case 1:
      injectedSQL.append(" or 2=2;");
      break;
    case 2:
      injectedSQL.append(" or 'hi'='hi';");
      break;
    case 3:
      injectedSQL.append(" or 'hack'='hack';");
      break;
    case 0:
    default:
      injectedSQL.append(" or 1=1;");
      break;
    }
  }
  
  return run_query(db, injectedSQL, records);
}


// DO NOT CHANGE
void dump_results(const std::string& sql, const std::vector< user_record >& records)
{
  std::cout << std::endl << "SQL: " << sql << " ==> " << records.size() << " records found." << std::endl;

  for (auto record : records)
  {
    std::cout << "User: " << std::get<1>(record) << " [UID=" << std::get<0>(record) << " PWD=" << std::get<2>(record) << "]" << std::endl;
  }
}

// DO NOT CHANGE
void run_queries(sqlite3* db)
{
  char* error_message = NULL;

  std::vector< user_record > records;

  // query all
  std::string sql = "SELECT * from USERS";
  if (!run_query(db, sql, records)) return;
  dump_results(sql, records);

  //  query 1
  sql = "SELECT ID, NAME, PASSWORD FROM USERS WHERE NAME='Fred'";
  if (!run_query(db, sql, records)) return;
  dump_results(sql, records);

  //  run query 1 with injection 5 times
  for (auto i = 0; i < 5; ++i)
  {
    if (!run_query_injection(db, sql, records)) continue;
    dump_results(sql, records);
  }

}

// You can change main by adding stuff to it, but all of the existing code must remain, and be in the
// in the order called, and with none of this existing code placed into conditional statements
int main()
{
  // initialize random seed:
  srand(time(nullptr));

  int return_code = 0;
  std::cout << "SQL Injection Example" << std::endl;

  // the database handle
  sqlite3* db = NULL;
  char* error_message = NULL;

  // open the database connection
  int result = sqlite3_open(":memory:", &db);

  if(result != SQLITE_OK)
  {
    std::cout << "Failed to connect to the database and terminating. ERROR=" << sqlite3_errmsg(db) << std::endl;
    return -1;
  }

  std::cout << "Connected to the database." << std::endl;

  // initialize our database
  if(!initialize_database(db))
  {
    std::cout << "Database Initialization Failed. Terminating." << std::endl;
    return_code = -1;
  }
  else
  {
    run_queries(db);
  }

  // close the connection if opened
  if(db != NULL)
  {
    sqlite3_close(db);
  }

  return return_code;
}

// Run program: Ctrl + F5 or Debug > Start Without Debugging menu
// Debug program: F5 or Debug > Start Debugging menu
