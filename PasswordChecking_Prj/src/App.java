import java.util.ArrayList;
import java.util.List;
import java.util.Scanner;

public class App {

    public static void main(String[] args) {
        Scanner in = new Scanner(System.in);   // Scanner reads what the user types

        boolean running = true;
        while (running) {                      // repeat the menu until the user picks 0
            System.out.println("\n===== PASSWORD POLICY CHECKER =====");
            System.out.println("1) Test a password");
            System.out.println("0) Exit");
            System.out.print("Choose: ");
            String choice = in.nextLine().trim();

            if (choice.equals("1")) {
                testPassword(in);
            } else if (choice.equals("0")) {
                running = false;               // this stops the loop
            } else {
                System.out.println("Invalid choice, try again.");
            }
        }
        in.close();
        System.out.println("Goodbye.");
    }

    private static void testPassword(Scanner in) {
        String username = null;                // null means "no username"

        System.out.print("Do you have a username? (y/n): ");
        String answer = in.nextLine().trim();

        if (answer.equalsIgnoreCase("y")) {    // y = also test the password against the username
            System.out.print("Enter your username: ");
            username = in.nextLine().trim();
        }

        System.out.print("Enter the password to test: ");
        String password = in.nextLine();

        List<String> history = new ArrayList<>();   // empty list: no old passwords to compare with

        // Each checker returns a list of broken rules. An empty list means the password is accepted.
        List<String> oldProblems = ExistingPolicyChecker.check(password, history);
        List<String> newProblems = ImprovedPolicyChecker.check(password, history, username, false);

        System.out.println();
        showResult("EXISTING POLICY", oldProblems);
        showResult("IMPROVED POLICY", newProblems);
    }

    // Prints ACCEPTED or REJECTED, and lists every broken rule.
    private static void showResult(String title, List<String> problems) {
        System.out.println("--- " + title + " ---");
        if (problems.isEmpty()) {
            System.out.println("  Result: ACCEPTED");
        } else {
            System.out.println("  Result: REJECTED");
            for (String problem : problems) {
                System.out.println("    - " + problem);
            }
        }
    }
}
