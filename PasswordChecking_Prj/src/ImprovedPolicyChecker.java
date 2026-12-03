import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * ImprovedPolicyChecker  (Member 2's part)
 *
 * Checks a password against the IMPROVED policy from our report (Task 1, Q3, Table 3),
 * so the team can compare it with ExistingPolicyChecker.
 *
 * RULES CHECKED HERE (numbers match Table 3):
 *   1  length: at least 12 characters ........ (16 for administrators = rule 10)
 *   2  blocklist: not a common password, and must not contain the username
 *   3  reuse: not one of the last 24 passwords
 * The other rules are not password checks (MFA, lockout, storage, password managers).
 *
 * USAGE (same idea as ExistingPolicyChecker):
 *   List<String> problems = ImprovedPolicyChecker.check(password, history);
 *   An EMPTY list means the password is compliant.
 */
public class ImprovedPolicyChecker {

    private static final int MIN_LENGTH_USER = 12;
    private static final int MIN_LENGTH_ADMIN = 16;
    private static final int HISTORY_SIZE = 24;

    // Different IDEs start the program from different folders, so we try a few places.
    private static final String[] BLOCKLIST_PATHS = {
            "Data/common_passwords.txt",
            "PasswordChecking_Prj/Data/common_passwords.txt",
            "../Data/common_passwords.txt"
    };

    // Loaded once, then reused.
    private static Set<String> blocklist = null;

    /** Short version: normal user, no username check. */
    public static List<String> check(String password, List<String> previousPasswords) {
        return check(password, previousPasswords, null, false);
    }

    /**
     * @param previousPasswords old passwords, OLDEST first, NEWEST last (empty list if none)
     * @param username          the user's username, or null
     * @param isAdmin           true for an administrator account
     * @return a list of broken rules; an EMPTY list means the password is compliant
     */
    public static List<String> check(String password, List<String> previousPasswords,
                                     String username, boolean isAdmin) {

        List<String> violations = new ArrayList<>();

        if (password == null) {
            violations.add("Password is missing.");
            return violations;
        }

        // ---------- Rule 1 (and 10): length ----------
        int minLength = isAdmin ? MIN_LENGTH_ADMIN : MIN_LENGTH_USER;
        if (password.length() < minLength) {
            violations.add("Rule 1 (length): must contain at least " + minLength + " characters.");
        }

        // ---------- Rule 2: blocklist (no forced uppercase / number rule on purpose) ----------
        String lowered = password.toLowerCase();

        if (getBlocklist().contains(lowered)) {
            violations.add("Rule 2 (blocklist): this is a common password.");
        }
        if (username != null && username.length() >= 3 && lowered.contains(username.toLowerCase())) {
            violations.add("Rule 2 (blocklist): must not contain the username.");
        }

        // ---------- Rule 3: cannot reuse the last 24 passwords ----------
        if (previousPasswords != null) {
            int startIndex = Math.max(0, previousPasswords.size() - HISTORY_SIZE);
            for (int i = startIndex; i < previousPasswords.size(); i++) {
                if (password.equals(previousPasswords.get(i))) {
                    violations.add("Rule 3 (reuse): password was used within the last " + HISTORY_SIZE + " passwords.");
                    break;
                }
            }
        }

        return violations;
    }

    /** Reads common_passwords.txt the first time it is needed. */
    private static Set<String> getBlocklist() {
        if (blocklist != null) {
            return blocklist;
        }
        blocklist = new HashSet<>();

        for (String file : BLOCKLIST_PATHS) {
            Path path = Paths.get(file);
            if (Files.exists(path)) {
                try {
                    for (String line : Files.readAllLines(path, StandardCharsets.UTF_8)) {
                        if (!line.trim().isEmpty()) {
                            blocklist.add(line.trim().toLowerCase());
                        }
                    }
                    return blocklist;
                } catch (IOException e) {
                    // try the next path
                }
            }
        }

        // File not found: use a tiny built-in list so the program still works.
        System.out.println("WARNING: common_passwords.txt not found, using a small built-in blocklist.");
        blocklist.addAll(Arrays.asList("password", "password1", "12345678", "qwerty123", "summer2026"));
        return blocklist;
    }

    // =====================================================================
    // Test area: runs the EXISTING and the IMPROVED policy side by side.
    // =====================================================================

    private static void runTest(String password, List<String> history, String username, boolean isAdmin) {
        List<String> oldProblems = ExistingPolicyChecker.check(password, history);
        List<String> newProblems = check(password, history, username, isAdmin);

        System.out.println("Password: " + password + (isAdmin ? "   (administrator)" : ""));
        System.out.println("  Existing policy: " + (oldProblems.isEmpty() ? "COMPLIANT" : "REJECTED"));
        System.out.println("  Improved policy: " + (newProblems.isEmpty() ? "COMPLIANT" : "REJECTED"));
        for (String p : newProblems) {
            System.out.println("    - " + p);
        }
        System.out.println();
    }

    public static void main(String[] args) {
        List<String> noHistory = new ArrayList<>();

        runTest("Password1", noHistory, null, false);                   // old accepts, improved rejects
        runTest("Ahmed2005", noHistory, null, false);                   // old accepts (too short for improved)
        runTest("correct horse battery staple", noHistory, null, false); // old rejects, improved accepts
        runTest("Ahmed.Alharbi-2026!", noHistory, "ahmed.alharbi", false); // contains the username
        runTest("MoonLamp2026x", noHistory, null, true);                // 13 characters: too short for an admin

        // The old policy remembers only 5 passwords, the improved policy remembers 24.
        List<String> history = Arrays.asList(
                "Spring-Garden-2026", "Summer-Garden-2026", "Autumn-Garden-2026",
                "Winter-Garden-2026", "Spring-Garden-2027", "Summer-Garden-2027");
        runTest("Spring-Garden-2026", history, null, false);
    }
}
