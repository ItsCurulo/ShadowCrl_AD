using System;
using System.DirectoryServices;
using System.Security.Principal;

namespace ShadowCrl_AD
{
    class MainTool
    {
        // Store the target LDAP path. If null, it uses the current domain.
        static string? targetLdapPath = null;

        static void Main(string[] args)
        {
            Console.Title = "ShadowCrl_AD - AD Enumeration Tool by @ItsCurulo";
            
            // Legal Disclaimer
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("\n[!] LEGAL DISCLAIMER: This tool is for educational purposes and authorized security testing ONLY.");
            Console.WriteLine("    Do not use on networks without explicit permission. The author is not responsible for misuse.");
            Console.WriteLine("    Press any key to accept and continue...");
            Console.ResetColor();
            Console.ReadKey();

            while (true)
            {
                Console.Clear();
                Console.ForegroundColor = ConsoleColor.Cyan;
                Console.WriteLine(@"
   _____ __               __              ______      __      ___    ____ 
  / ___// /_  ____ _____/ /___ _      __ / ____/_____/ /__   /   |  / __ \
  \__ \/ __ \/ __ `/ __  / __ \ | /| / / /   / ___/ / / _ \ / /| | / / / /
 ___/ / / / / /_/ / /_/ / /_/ / |/ |/ / /___/ /  / / /  __// ___ |/ /_/ / 
/____/_/ /_/\__,_/\__,_/\____/|__/|__/  \____/_/  /_/\___/_/   |_/_____/  
                                                                          
                v1.0 - By @ItsCurulo
");
                Console.ResetColor();
                
                // Show current target
                string currentTarget = targetLdapPath == null ? "Current Domain" : targetLdapPath.Replace("LDAP://", "");
                Console.WriteLine($"[ Current Target: {currentTarget} ]\n");

                Console.WriteLine("1. Enumerate Users (Detect Admins)");
                Console.WriteLine("2. Enumerate Groups (Detect Domain Admins)");
                Console.WriteLine("3. Kerberoasting (Find Vulnerable Accounts)");
                Console.WriteLine("4. Set Target Domain");
                Console.WriteLine("5. Exit");
                Console.Write("\n[?] Choose an option: ");

                string opcion = Console.ReadLine();

                switch (opcion)
                {
                    case "1":
                        EnumerateUsers();
                        break;
                    case "2":
                        EnumerateGroups();
                        break;
                    case "3":
                        Kerberoasting();
                        break;
                    case "4":
                        SetTargetDomain();
                        break;
                    case "5":
                        return;
                    default:
                        Console.WriteLine("Invalid option.");
                        break;
                }
                
                Console.WriteLine("\nPress any key to return to menu...");
                Console.ReadKey();
            }
        }

        static void SetTargetDomain()
        {
            Console.Write("\n[?] Enter target domain (e.g. corp.local) or leave empty for Current: ");
            string input = Console.ReadLine();
            
            if (string.IsNullOrWhiteSpace(input))
            {
                targetLdapPath = null;
                Console.WriteLine("[+] Target set to Current Domain.");
            }
            else
            {
                targetLdapPath = "LDAP://" + input.Trim();
                Console.WriteLine($"[+] Target set to {targetLdapPath}");
            }
        }

        static void EnumerateUsers()
        {
            Console.WriteLine("\n[*] Searching for users...");
            try
            {
                DirectoryEntry entry = targetLdapPath == null ? new DirectoryEntry() : new DirectoryEntry(targetLdapPath);
                
                DirectorySearcher searcher = new DirectorySearcher(entry);
                searcher.Filter = "(&(objectClass=user)(objectCategory=person))";
                
                foreach (SearchResult result in searcher.FindAll())
                {
                    DirectoryEntry user = result.GetDirectoryEntry();
                    string name = (string)user.Properties["samaccountname"].Value;
                    
                    if (user.Properties["adminCount"].Value != null)
                    {
                        Console.ForegroundColor = ConsoleColor.Red;
                        Console.WriteLine("[!] ADMIN DETECTED: " + name);
                        Console.ResetColor();
                    }
                    else
                    {
                        Console.WriteLine("User: " + name);
                    }
                }
            }
            catch (Exception ex) { Console.WriteLine("Error: " + ex.Message); }
        }

        static void EnumerateGroups()
        {
            Console.WriteLine("\n[*] Searching for critical groups...");
            try
            {
                DirectoryEntry entry = targetLdapPath == null ? new DirectoryEntry() : new DirectoryEntry(targetLdapPath);
                
                DirectorySearcher searcher = new DirectorySearcher(entry);
                searcher.Filter = "(objectClass=group)";
                
                foreach (SearchResult result in searcher.FindAll())
                {
                    DirectoryEntry group = result.GetDirectoryEntry();
                    string name = (string)group.Properties["name"].Value;

                    if (name.Contains("Admin"))
                    {
                        Console.ForegroundColor = ConsoleColor.Magenta;
                        Console.WriteLine("[*] GROUP: " + name);
                        if(group.Properties["member"].Count > 0)
                        {
                            foreach (var member in group.Properties["member"])
                                Console.WriteLine("    -> " + member);
                        }
                        else 
                        {
                            Console.WriteLine("    (Empty)");
                        }
                        Console.ResetColor();
                    }
                }
            }
            catch (Exception ex) { Console.WriteLine("Error: " + ex.Message); }
        }

        static void Kerberoasting()
        {
            Console.WriteLine("\n[*] Searching for Kerberoastable accounts...");
            try
            {
                DirectoryEntry entry = targetLdapPath == null ? new DirectoryEntry() : new DirectoryEntry(targetLdapPath);
                
                DirectorySearcher searcher = new DirectorySearcher(entry);
                searcher.Filter = "(&(objectClass=user)(servicePrincipalName=*))";

                foreach (SearchResult result in searcher.FindAll())
                {
                    DirectoryEntry user = result.GetDirectoryEntry();
                    string name = (string)user.Properties["samaccountname"].Value;
                    
                    if (name != "krbtgt" && !name.EndsWith("$")) 
                    {
                        Console.ForegroundColor = ConsoleColor.Green;
                        Console.WriteLine("\n[$$$] VULNERABLE: " + name);
                        Console.WriteLine("      SPN: " + user.Properties["servicePrincipalName"][0]);
                        Console.ResetColor();
                    }
                }
            }
            catch (Exception ex) { Console.WriteLine("Error: " + ex.Message); }
        }
    }
}
