let validatedRecipients = [];

const validateButton = document.getElementById("validateButton");
const sendButton = document.getElementById("sendButton");

validateButton.addEventListener("click", async function () {

    const recipients = document.getElementById("recipients").value;

    const resultBox = document.getElementById("validationResult");

    sendButton.disabled = true;
    validatedRecipients = [];

    resultBox.textContent = "Checking email addresses...";

    try {

        const response = await fetch("/validate", {
            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                recipients: recipients
            })
        });

        const data = await response.json();

        if (!response.ok) {
            resultBox.textContent = data.message;
            return;
        }

        validatedRecipients = data.valid;

        resultBox.innerHTML = `
            <p>Valid emails: ${data.valid_count}</p>
            <p>Invalid emails: ${data.invalid_count}</p>
            <p>Duplicate emails are automatically removed.</p>
            <p>Invalid addresses: ${
                data.invalid.length
                    ? data.invalid.join(", ")
                    : "None"
            }</p>
        `;

        sendButton.disabled = data.valid_count === 0;

    } catch (error) {

        resultBox.textContent =
            "Unable to connect to the Flask server.";

        console.error(error);

    }

});

sendButton.addEventListener("click", async function () {

    const recipients = document.getElementById("recipients").value;
    const subject = document.getElementById("subject").value.trim();
    const message = document.getElementById("message").value.trim();

    const resultBox = document.getElementById("sendResult");

    if (!subject || !message) {
        resultBox.textContent =
            "Please enter both subject and message.";
        return;
    }

    if (validatedRecipients.length === 0) {
        resultBox.textContent =
            "Please validate recipients first.";
        return;
    }

    const confirmed = confirm(
        "Send this email individually to " +
        validatedRecipients.length +
        " recipients?"
    );

    if (!confirmed) {
        return;
    }

    sendButton.disabled = true;
    validateButton.disabled = true;

    resultBox.textContent = "Sending emails...";

    try {

        const response = await fetch("/send", {
            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                recipients: recipients,
                subject: subject,
                message: message
            })
        });

        const data = await response.json();

        if (!response.ok) {
            resultBox.textContent =
                data.message || "Unable to send emails.";
            return;
        }

        const lines = [
            "Sending completed.",
            "Successfully sent: " + data.sent_count,
            "Failed: " + data.failed_count,
            "",
            ...data.results.map(
                item => item.email + " - " + item.status
            )
        ];

        resultBox.textContent = lines.join("\n");

    } catch (error) {

        resultBox.textContent =
            "Unable to connect to the server.";

        console.error(error);

    } finally {

        sendButton.disabled = false;
        validateButton.disabled = false;

    }

});
const dashboardMenu = document.getElementById("dashboardMenu");
const composeMenu = document.getElementById("composeMenu");

const menuItems = document.querySelectorAll(".menu-item");

menuItems.forEach(item => {

    item.addEventListener("click", function () {

        menuItems.forEach(menu => {
            menu.classList.remove("active");
        });

        this.classList.add("active");

    });

});
const profileButton = document.getElementById("profileButton");
const profileMenu = document.getElementById("profileMenu");

if (profileButton && profileMenu) {
    profileButton.addEventListener("click", function () {
        profileMenu.classList.toggle("show");
    });
}

const uploadFileButton = document.getElementById("uploadFileButton");

if (uploadFileButton) {

    uploadFileButton.addEventListener("click", async function () {

        const fileInput = document.getElementById("recipientFile");
        const uploadResult = document.getElementById("uploadResult");
        const recipientsField = document.getElementById("recipients");

        if (!fileInput.files.length) {
            uploadResult.textContent = "Please select a CSV or Excel file.";
            return;
        }

        const formData = new FormData();
        formData.append("file", fileInput.files[0]);

        uploadFileButton.disabled = true;
        uploadResult.textContent = "Uploading recipients...";

        try {

            const response = await fetch("/upload_recipients", {
                method: "POST",
                body: formData
            });

            const data = await response.json();

            if (!response.ok) {
                uploadResult.textContent = data.message || "Upload failed.";
                return;
            }

            recipientsField.value = data.recipients.join("\n");

            // Require fresh validation after every upload.
            validatedRecipients = [];
            sendButton.disabled = true;

            uploadResult.textContent =
                data.count + " email addresses uploaded successfully. Please validate them.";

            fileInput.value = "";

        } catch (error) {

            uploadResult.textContent = "Unable to upload the file.";
            console.error(error);

        } finally {

            uploadFileButton.disabled = false;

        }

    });

}

const clearRecipientsButton = document.getElementById("clearRecipients");

if (clearRecipientsButton) {
    clearRecipientsButton.addEventListener("click", function () {
        document.getElementById("recipients").value = "";
    });
}


