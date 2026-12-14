"""
Interactive DAC Session Module
Independent Work 1: Implementation of a Discretionary
Information Security Policy Model

Every request goes through the access matrix (reference monitor):
    read  - allowed only with Read Access on the object
    write - allowed only with Write Access on the object
    grant - allowed only with Delegate Rights on the object; the user can pass on
            only a right he or she already has; the access matrix is updated
    quit  - ends the session and asks for the next user
Type "exit" at the "User:" prompt to stop the program.

Run:
    python dac_session.py
"""

from access_matrix import (
    SUBJECTS, OBJECTS, MATRIX_FILE, READ, WRITE, DELEGATE,
    has_right, add_right, describe, generate_matrix, load_matrix, save_matrix,
)

# Names a user can type when granting a right, mapped to bit numbers.
RIGHT_NAMES = {"read": READ, "write": WRITE, "grant": DELEGATE, "delegate": DELEGATE}

DENIED = "Operation denied. You do not have permission to perform this action."


def find_subject(name):
    """Return the row index of a login identifier, or None if it is unknown."""
    for i, subject in enumerate(SUBJECTS):
        if subject.lower() == name.strip().lower():
            return i
    return None


def ask_object(question):
    """Ask for an object by number (1..N) or by name.

    Return its column index, or None if the object is unknown.
    """
    answer = input(question).strip()
    if answer.isdigit() and 1 <= int(answer) <= len(OBJECTS):
        return int(answer) - 1
    for j, obj in enumerate(OBJECTS):
        if obj.lower() == answer.lower():
            return j
    print("Unknown object. Use a number from 1 to", len(OBJECTS))
    return None


def show_permissions(matrix, s):
    print("Your permissions:")
    for j, obj in enumerate(OBJECTS):
        print(f" Object{j + 1} ({obj}): {describe(matrix[s][j])}")


def do_access(matrix, s, bit):
    j = ask_object("Which object is the operation performed on? ")
    if j is None:
        return
    if has_right(matrix[s][j], bit):
        print("Operation succeeded.")
    else:
        print(DENIED)


def do_grant(matrix, s):
    j = ask_object("For which object is the right being granted? ")
    if j is None:
        return
    right = input("Which right is being granted? ").strip().lower()
    if right not in RIGHT_NAMES:
        print("Unknown right. Use read, write or grant.")
        return
    target_name = input("To which user is the right being granted? ").strip()
    t = find_subject(target_name)
    if t is None:
        print("Unknown user. Operation cancelled.")
        return
    if t == s:
        print("You cannot grant a right to yourself.")
        return

    bit = RIGHT_NAMES[right]
    # The user must have Delegate Rights on the object and must own the right itself.
    if not has_right(matrix[s][j], DELEGATE) or not has_right(matrix[s][j], bit):
        print(DENIED)
        return

    matrix[t][j] = add_right(matrix[t][j], bit)
    save_matrix(matrix)
    print("Operation succeeded.")
    print(f"{SUBJECTS[t]} now has on Object{j + 1}: {describe(matrix[t][j])}")


def run_session(matrix, s):
    show_permissions(matrix, s)
    while True:
        try:
            command = input("Awaiting your commands> ").strip().lower()
        except EOFError:
            command = "quit"
        if command == "read":
            do_access(matrix, s, READ)
        elif command == "write":
            do_access(matrix, s, WRITE)
        elif command == "grant":
            do_grant(matrix, s)
        elif command == "quit":
            print(f"Session for user {SUBJECTS[s]} ended. Goodbye!")
            return
        elif command == "help":
            print("Commands: read, write, grant, quit")
        elif command:
            print("Unknown command. Commands: read, write, grant, quit")


def main():
    if MATRIX_FILE.exists():
        matrix = load_matrix()
    else:
        matrix = generate_matrix()
        save_matrix(matrix)

    while True:
        try:
            name = input("User: ").strip()
        except EOFError:
            break
        if name.lower() == "exit":
            print("Program finished.")
            break
        s = find_subject(name)
        if s is None:
            print("Identification failed. Unknown user identifier.")
            continue
        print("Identification succeeded. Welcome to the system.")
        run_session(matrix, s)


if __name__ == "__main__":
    main()
