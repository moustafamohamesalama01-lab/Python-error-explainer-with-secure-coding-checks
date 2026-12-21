"""Explanations of Python errors.

For each error: what it means, and a list of options.
Each option has two parts: "se" (when it applies to you) and "come" (what to do).
"""

SPIEGAZIONI = {
    "NameError": {
        "cosa": "You are using a name (variable or function) that Python does not know.",
        "opzioni": [
            {
                "se": "You misspelled the name.",
                "come": "Check upper and lower case. 'Name' and 'name' are different.",
            },
            {
                "se": "The variable does not exist yet.",
                "come": "Create the variable before using it, for example: name = 'Ali'",
            },
            {
                "se": "It is a function from a module.",
                "come": "You are missing an import at the top of the file, for example: import math",
            },
        ],
    },
    "SyntaxError": {
        "cosa": "Python does not understand how you wrote the line. Also look at the line above: the error is sometimes there.",
        "opzioni": [
            {
                "se": "It is an if, for, while or def.",
                "come": "Put a colon at the end of the line: if x == 1:",
            },
            {
                "se": "There are parentheses or quotes.",
                "come": "Check that every parenthesis and every quote is closed.",
            },
            {
                "se": "A comma or an operator is missing between two parts, for example print(\"Hello\" name).",
                "come": "Add what is missing: a comma, print(\"Hello\", name), or a + between texts.",
            },
            {
                "se": "You used '=' inside an if.",
                "come": "To compare, use '==': if x == 1:",
            },
        ],
    },
    "IndentationError": {
        "cosa": "The spaces at the start of the line are not correct.",
        "opzioni": [
            {
                "se": "You are inside an if, for or def.",
                "come": "The line must have 4 more spaces than the line above it.",
            },
            {
                "se": "You mixed Tab and spaces.",
                "come": "Use only one of the two. In Visual Studio Code: press Ctrl+Shift+P, type 'Convert Indentation to Spaces' and choose 4. If Python says TabError, it is the same problem.",
            },
        ],
    },
    "TypeError": {
        "cosa": "You are using a value of the wrong type, or you are calling a function with the wrong arguments.",
        "opzioni": [
            {
                "se": "You join a number and a text.",
                "come": "Convert with str() or int(): 'I am ' + str(5) + ' years old'",
            },
            {
                "se": "The number comes from input() and you do a calculation with it.",
                "come": "input() always gives a text. Convert it right away: age = int(input('Age: '))",
            },
            {
                "se": "Python says that arguments are missing or that there are too many.",
                "come": "Count the parameters in the def and the arguments in the call: they must be the same.",
            },
            {
                "se": "You use an operation on a type that does not support it (for example len(5) or 'a' - 1).",
                "come": "Check the type of the value with type(value). len() wants a text or a list, '-' wants two numbers.",
            },
        ],
    },
    "IndexError": {
        "cosa": "You are asking for a position that does not exist in the list.",
        "opzioni": [
            {
                "se": "You start counting from 1.",
                "come": "In Python you start from 0. The first element is my_list[0].",
            },
            {
                "se": "You want the last element.",
                "come": "Use my_list[-1], or my_list[len(my_list) - 1]. This works only if the list is not empty.",
            },
            {
                "se": "You are in a for loop with range().",
                "come": "Valid indexes go from 0 to len(my_list) - 1: write range(len(my_list)), not range(len(my_list) + 1).",
            },
            {
                "se": "The list might be empty.",
                "come": "Check first: if len(my_list) > 0:",
            },
        ],
    },
    "ValueError": {
        "cosa": "The value has the right type, but its content is not acceptable.",
        "opzioni": [
            {
                "se": "You use int() or float() on a text.",
                "come": "The user must type a number. Handle the error instead of guessing: try: n = int(text), then except ValueError: print('Please type a number'). Do not use isdigit(): it rejects valid numbers such as -5 or 3.5.",
            },
            {
                "se": "You unpack a list.",
                "come": "Check that the list has as many elements as you expect.",
            },
        ],
    },
    "KeyError": {
        "cosa": "You are looking in a dictionary for a key that is not there.",
        "opzioni": [
            {
                "se": "You misspelled the key.",
                "come": "Check upper and lower case.",
            },
            {
                "se": "The key might be missing.",
                "come": "Use .get(), which does not raise an error but returns None if the key is missing: dictionary.get('key'). Better still, use a default value: dictionary.get('key', 0)",
            },
        ],
    },
    "AttributeError": {
        "cosa": "You are calling something on an object that the object does not have.",
        "opzioni": [
            {
                "se": "You misspelled the method name.",
                "come": "Check how it is written. With dir(object) you can see what it has.",
            },
            {
                "se": "The value is None.",
                "come": "The function did not return anything. Check that you wrote return.",
            },
        ],
    },
    "ModuleNotFoundError": {
        "cosa": "Python cannot find the module you want to import.",
        "opzioni": [
            {
                "se": "You misspelled the name.",
                "come": "Check how it is written in the import.",
            },
            {
                "se": "It is an external module.",
                "come": "Install it from the terminal: pip install package_name. The package name can be different from the name in the import (for example, import cv2 is installed with pip install opencv-python): check the documentation.",
            },
        ],
    },
    "FileNotFoundError": {
        "cosa": "Python cannot find the file you want to open.",
        "opzioni": [
            {
                "se": "You misspelled the name.",
                "come": "Check how it is written, extension included.",
            },
            {
                "se": "The file is in another folder.",
                "come": "Write the correct path, or open the right folder in the terminal.",
            },
        ],
    },
    "ZeroDivisionError": {
        "cosa": "You are dividing by zero.",
        "opzioni": [
            {
                "se": "The divisor comes from an input.",
                "come": "Check first: if divisor != 0:",
            },
            {
                "se": "The divisor is a variable that can be 0, for example len(my_list) of an empty list.",
                "come": "Check first: if len(my_list) > 0: average = total / len(my_list)",
            },
        ],
    },
    "UnboundLocalError": {
        "cosa": "Inside a function you use a variable before giving it a value. Python treats it as local to the function, even if a variable with the same name exists outside it.",
        "opzioni": [
            {
                "se": "You want to use the value the variable has outside the function.",
                "come": "Pass it as a parameter: def f(x): return x + 1",
            },
            {
                "se": "You want to change the variable that is outside the function.",
                "come": "Write global x as the first line of the function, or better: return the new value with return and assign it outside.",
            },
        ],
    },
    "ImportError": {
        "cosa": "The module exists, but it does not contain the name you asked for with from ... import ....",
        "opzioni": [
            {
                "se": "You misspelled the name after import.",
                "come": "Check how it is written. With dir(module) you can see what it contains, for example dir(math).",
            },
            {
                "se": "Your file has the same name as a Python module (for example random.py or math.py).",
                "come": "Rename your file to a different name and delete the __pycache__ folder.",
            },
        ],
    },
    "EOFError": {
        "cosa": "The program called input(), but there was nothing to read.",
        "opzioni": [
            {
                "se": "You ran the program without a keyboard, for example with an empty input file.",
                "come": "Run it from a normal terminal and type the answer when it asks for it.",
            },
            {
                "se": "You pressed Ctrl+D (Linux and Mac) or Ctrl+Z (Windows) while the program was waiting.",
                "come": "Run the program again and answer with some text.",
            },
        ],
    },
}
