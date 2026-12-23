#include "Icons.h"

#include <QPainter>
#include <QSvgRenderer>
#include <QtMath>

using namespace Qt::StringLiterals;

namespace {

// On a 16x16 grid, stroked 1.5 wide with round ends.
QString body(Icons::Name name)
{
    using N = Icons::Name;
    switch (name) {
    case N::Clock:
        return u"<circle cx='8' cy='8' r='6.3'/><path d='M8 4.6V8l2.4 1.5'/>"_s;
    case N::Globe:
        return u"<circle cx='8' cy='8' r='6.3'/><ellipse cx='8' cy='8' rx='2.8' ry='6.3'/><path d='M1.8 8h12.4'/>"_s;
    case N::Route:
        return u"<circle cx='3.5' cy='12.5' r='1.6'/><circle cx='12.5' cy='3.5' r='1.6'/>"
               u"<path d='M5.1 12.5h4.4a2.5 2.5 0 0 0 0-5h-3a2.5 2.5 0 0 1 0-5h4.4'/>"_s;
    case N::Plug:
        return u"<rect x='3' y='5' width='10' height='6' rx='1.8'/><path d='M6 5V2.2M10 5V2.2M8 11v3'/>"_s;
    case N::Expand:
        return u"<path d='M9.5 2.5h4v4M13.5 2.5 9 7M6.5 13.5h-4v-4M2.5 13.5 7 9'/>"_s;
    case N::Key:
        return u"<circle cx='5.3' cy='10.7' r='3'/><path d='m7.5 8.5 6-6M11.6 4.4l1.8 1.8'/>"_s;
    case N::Warning:
        return u"<path d='M8 2.2 14.3 13.5H1.7Z'/><path d='M8 6.6v3.1M8 11.7v.05'/>"_s;
    case N::Refresh:
        return u"<path d='M13.3 8.2A5.3 5.3 0 1 1 11.7 4.3'/><path d='M13.3 2.4v3.4H9.9'/>"_s;
    case N::Search:
        return u"<circle cx='7' cy='7' r='4.6'/><path d='m10.4 10.4 3.3 3.3'/>"_s;
    case N::Paste:
        return u"<rect x='3.5' y='3.2' width='9' height='11' rx='1.8'/><path d='M6 3.2V2h4v1.2M6 7.5h4M6 10h2.6'/>"_s;
    case N::Power:
        return u"<path d='M8 1.8v6'/><path d='M4.5 4.2a5.2 5.2 0 1 0 7 0'/>"_s;
    case N::More:
        return u"<circle cx='3.5' cy='8' r='.7'/><circle cx='8' cy='8' r='.7'/><circle cx='12.5' cy='8' r='.7'/>"_s;
    case N::Check:
        return u"<path d='m3.2 8.4 3 3 6.6-6.8'/>"_s;
    case N::Shield:
        return u"<path d='M8 1.7c1.7 1.4 3.6 2 5.4 2v3.8c0 3.1-2.1 5.4-5.4 6.8C4.7 12.9 2.6 10.6 2.6 7.5V3.7"
               u"c1.8 0 3.7-.6 5.4-2Z'/>"_s;
    case N::Copy:
        return u"<rect x='5.5' y='5.5' width='8' height='8' rx='1.6'/><path d='M3.8 10.5h-.3a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v.3'/>"_s;
    case N::Document:
        return u"<path d='M4 1.8h5l3.2 3.2v8.2a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V2.8a1 1 0 0 1 1-1Z'/><path d='M8.8 1.8V5.2h3.4M5.5 8.2h5M5.5 10.8h5'/>"_s;
    case N::Phone:
        return u"<rect x='4.3' y='1.5' width='7.4' height='13' rx='1.8'/><path d='M7 12.3h2'/>"_s;
    case N::Star:
        return u"<path d='m8 2 1.8 3.8 4.1.5-3 2.8.8 4.1L8 11.2 4.3 13.2l.8-4.1-3-2.8 4.1-.5Z'/>"_s;
    case N::Info:
        return u"<circle cx='8' cy='8' r='6.3'/><path d='M8 7.3v3.9M8 4.9v.05'/>"_s;
    case N::Close:
        return u"<path d='m4.2 4.2 7.6 7.6M11.8 4.2l-7.6 7.6'/>"_s;
    case N::Server:
        return u"<rect x='2.3' y='2.5' width='11.4' height='4.5' rx='1.2'/><rect x='2.3' y='9' width='11.4' height='4.5' rx='1.2'/>"
               u"<path d='M5 4.75h.05M5 11.25h.05'/>"_s;
    case N::Gear:
        return u"<circle cx='8' cy='8' r='2.1'/>"
               u"<path d='M6.9 1.8h2.2l.4 1.8 1.2.7 1.8-.6 1.1 1.9-1.4 1.2v1.4l1.4 1.2-1.1 1.9-1.8-.6-1.2.7-.4 1.8H6.9"
               u"l-.4-1.8-1.2-.7-1.8.6-1.1-1.9 1.4-1.2V7.3L2.4 6.1l1.1-1.9 1.8.6 1.2-.7Z'/>"_s;
    case N::Plus:
        return u"<path d='M8 3v10M3 8h10'/>"_s;
    case N::Bell:
        return u"<path d='M4 11.3V7.2a4 4 0 0 1 8 0v4.1l1.2 1.2H2.8Z'/><path d='M6.6 14h2.8'/>"_s;
    case N::Wrench:
        return u"<path d='M10.8 1.9a3.6 3.6 0 0 0-3.4 4.8L2.3 11.8a1.4 1.4 0 0 0 2 2l5.1-5.1a3.6 3.6 0 0 0 4.7-4.6"
               u"l-2.1 2.1-1.9-.5-.5-1.9 2.1-2.1a3.6 3.6 0 0 0-.9-.1Z'/>"_s;
    case N::Folder:
        return u"<path d='M2 4.3a1 1 0 0 1 1-1h3.3l1.5 1.5H13a1 1 0 0 1 1 1v6.6a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1Z'/>"_s;
    case N::Ring:
        return u"<circle cx='8' cy='8' r='3.2'/>"_s;
    case N::Dash:
        return u"<path d='M4.8 8h6.4'/>"_s;
    case N::Pointer:
        return u"<path d='M4.2 2.4v10.3l2.8-2.6 1.9 4.1 1.8-.8-1.9-4.1 3.8-.3Z'/>"_s;
    case N::Chevron:
        return u"<path d='m6 3.5 4.5 4.5L6 12.5'/>"_s;
    case N::Eye:
        return u"<path d='M1.6 8S4 3.6 8 3.6 14.4 8 14.4 8 12 12.4 8 12.4 1.6 8 1.6 8Z'/>"
               u"<circle cx='8' cy='8' r='2'/>"_s;
    case N::Download:
        return u"<path d='M8 2.2v8M4.8 7.2 8 10.4l3.2-3.2M2.8 13.4h10.4'/>"_s;
    }
    return {};
}

} // namespace

QPixmap Icons::pixmap(Name name, const QColor &color, int size, qreal scale)
{
    const QString svg = u"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='none' stroke='black'"
                        u" stroke-width='1.5' stroke-linecap='round' stroke-linejoin='round'>"_s
        + body(name) + u"</svg>"_s;
    QSvgRenderer renderer(svg.toUtf8());
    const int side = qCeil(size * scale);
    QPixmap out(side, side);
    out.fill(Qt::transparent);
    {
        QPainter p(&out);
        p.setRenderHint(QPainter::Antialiasing);
        renderer.render(&p, QRectF(0, 0, side, side));
        // the drawing becomes the shape the color fills
        p.setCompositionMode(QPainter::CompositionMode_SourceIn);
        p.fillRect(out.rect(), color);
    }
    out.setDevicePixelRatio(scale);
    return out;
}

QIcon Icons::icon(Name name, const QColor &color, int size)
{
    QIcon icon;
    for (const qreal scale : {1.0, 2.0, 3.0})
        icon.addPixmap(pixmap(name, color, size, scale));
    return icon;
}
