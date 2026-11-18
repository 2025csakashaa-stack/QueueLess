self.addEventListener("push", function (event) {
    let data = {};

    if (event.data) {
        try {
            data = event.data.json();
        } catch (error) {
            data = {
                title: "QueueLess",
                body: event.data.text()
            };
        }
    }

    const title = data.title || "QueueLess";

    const options = {
        body: data.body || "Your meal is ready! Please collect it.",
        data: {
            url: data.url || "/"
        }
    };

    event.waitUntil(
        self.registration.showNotification(title, options)
    );
});

self.addEventListener("notificationclick", function (event) {
    event.notification.close();

    const targetUrl =
        event.notification.data?.url || "/";

    event.waitUntil(
        clients.openWindow(targetUrl)
    );
});