#pragma once

#include <QColor>
#include <QIcon>
#include <QPixmap>

// Line icons, drawn for this app, in any color and at any scale.
namespace Icons {

enum class Name {
    Clock,
    Globe,
    Route,
    Plug,
    Expand,
    Key,
    Warning,
    Refresh,
    Search,
    Paste,
    Power,
    More,
    Check,
    Shield,
    Copy,
    Document,
    Phone,
    Star,
    Info,
    Close,
    Server,
    Gear,
    Plus,
    Bell,
    Wrench,
    Folder,
    Ring,
    Dash,
    Pointer,
    Chevron,
    Eye,
    Download,
};

// `size` is in device-independent pixels.
QPixmap pixmap(Name name, const QColor &color, int size = 14, qreal scale = 2.0);
QIcon icon(Name name, const QColor &color, int size = 14);

} // namespace Icons
