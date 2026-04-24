# List of  words commonly used in phishing URLs
suspicious_words = ["login", "verify", "bank", "secure", "update"]


# Function to check the URL contains an IP address instead of a domain name
def has_ip(url):
    # Split the URL into parts using "." (dot)
    parts = url.split(".")
    
    count = 0  # Counter to count numericvalues
    
    # Loop through each part of the URL
    for part in parts:
        # Check if this part is only digits (like 192 or 168)
        if part.isdigit():
            count += 1  # Increase counter
    
    # If we find 4 numeric parts → it's likely an IP address
    if count >= 4:
        return True
    
    return False


# Function to check if the URL contains suspicious words
def has_suspicious_words(url):
    found_words = []  # List to store detected words
    
    # Loop through each suspicious word
    for word in suspicious_words:
        # Convert URL to lowercase to avoid case issues
        if word in url.lower():
            found_words.append(word)  # Add word to list
    
    return found_words


# Function to check if the URL is too long
def is_too_long(url):
    # If length of URL is more than 50 characters → suspicious
    if len(url) > 50:
        return True
    
    return False


# Function to check if URL contains '@' symbol
def has_at_symbol(url):
    # وجود @ ممكن يخدع المستخدم
    if "@" in url:
        return True
    
    return False


# Function to check if there are too many dashes "-"
def has_many_dashes(url):
    # Count number of '-' in URL
    if url.count("-") > 2:
        return True
    
    return False


# Main function that analyzes the URL
def analyze_url(url):
    score = 0  # Risk score
    reasons = []  # List to explain why it's suspicious

    # Check for IP address
    if has_ip(url):
        score += 1
        reasons.append("Contains IP address")

    # Check for suspicious words
    suspicious = has_suspicious_words(url)
    if len(suspicious) > 0:
        score += len(suspicious)  # Add score for each word
        for word in suspicious:
            reasons.append(f"Suspicious word: {word}")

    # Check URL length
    if is_too_long(url):
        score += 1
        reasons.append("URL is too long")

    # Check for '@'
    if has_at_symbol(url):
        score += 1
        reasons.append("Contains @ symbol")

    # Check for too many '-'
    if has_many_dashes(url):
        score += 1
        reasons.append("Too many dashes (-)")

    # Final decision based on score
    if score >= 3:
        status = " XXX Phishing Website XXX"
    else:
        status = " Safe Website"

    # Return results
    return status, score, reasons


# ===== Program starts here =====

# Ask user to enter a URL
url = input("Enter URL: ")

# Call the analysis function
status, score, reasons = analyze_url(url)

# Print results
print("\nResult:")
print(status)
print("Risk Score:", score)

print("Reasons:")
# Loop through reasons and print each one
for r in reasons:
    print("-", r)
