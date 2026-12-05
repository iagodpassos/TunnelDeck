#include "LogView.h"

#include "ui/Widgets.h"

#include <QClipboard>
#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QPlainTextEdit>
#include <QProcess>
#include <QRegularExpression>
#include <QScrollBar>
#include <QSyntaxHighlighter>
#include <QUrl>
#include <QVBoxLayout>

using namespace std::chrono_literals;
using namespace Qt::StringLiterals;

// Colors each line by what it says: failures, warnings, success.
class LogColors : public QSyntaxHighlighter
{
public:
    LogColors(QTextDocument *document, QWidget *owner)
        : QSyntaxHighlighter(document)
        , m_owner(owner)
    {
    }

protected:
    void highlightBlock(const QString &text) override
    {
        static const QRegularExpression bad(
            uR"(\b(error|fatal|fail(ed|ure)?|refused|denied|rejected|cannot|could not|unreachable|timed? ?out)\b)"_s,
            QRegularExpression::CaseInsensitiveOption);
        static const QRegularExpression warn(uR"(\b(warn(ing)?|retry(ing)?|reconnect\w*|restart\w*)\b)"_s,
                                             QRegularExpression::CaseInsensitiveOption);
        static const QRegularExpression good(
            uR"(\b(connected|established|up and running|initialization sequence completed|tunnel is up)\b)"_s,
            QRegularExpression::CaseInsensitiveOption);
        std::optional<Theme::Tone> tone;
        if (bad.match(text).hasMatch())
            tone = Theme::Tone::Failed;
        else if (warn.match(text).hasMatch())
            tone = Theme::Tone::Again;
        else if (good.match(text).hasMatch())
            tone = Theme::Tone::Up;
        if (tone)
            setFormat(0, int(text.size()), Theme::ink(*tone, Theme::isDark(m_owner)));
    }

private:
    QWidget *m_owner;
};

LogView::LogView(QWidget *parent)
    : QWidget(parent)
{
    m_where = new Ui::Text({}, 0.88, QFont::Normal, Ui::Text::Ink::Faint);
    m_where->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_copy = new Ui::Button(tr("Copy"), Ui::Button::Kind::Plain);
    m_copy->setGlyph(Icons::Name::Copy);
    m_reveal = new Ui::Button(tr("Show in Finder"), Ui::Button::Kind::Plain);
    m_reveal->setGlyph(Icons::Name::Document);
#ifndef Q_OS_MACOS
    m_reveal->setText(tr("Open Folder"));
#endif
    connect(m_copy, &QPushButton::clicked, this, [this] { QGuiApplication::clipboard()->setText(m_text->toPlainText()); });
    connect(m_reveal, &QPushButton::clicked, this, &LogView::reveal);

    m_text = new QPlainTextEdit;
    m_text->setReadOnly(true);
    m_text->setFrameShape(QFrame::NoFrame);
    m_text->setFont(Theme::mono(0.92));
    m_text->setLineWrapMode(QPlainTextEdit::WidgetWidth);
    m_text->setMaximumBlockCount(5000);
    m_text->setAccessibleName(tr("Log"));
    // the card behind it shows through
    QPalette clear = m_text->palette();
    clear.setColor(QPalette::Base, Qt::transparent);
    m_text->setPalette(clear);
    m_colors = new LogColors(m_text->document(), this);

    auto *card = new Ui::Card;
    card->setRadius(12);
    auto *inside = new QVBoxLayout(card);
    inside->setContentsMargins(10, 8, 6, 8);
    inside->addWidget(m_text);

    auto *top = new QHBoxLayout;
    top->setContentsMargins(0, 0, 0, 0);
    top->addWidget(m_where, 1);
    top->addWidget(m_copy);
    top->addWidget(m_reveal);
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(8);
    layout->addLayout(top);
    layout->addWidget(card, 1);

    m_timer.setInterval(2s);
    connect(&m_timer, &QTimer::timeout, this, [this] { reload(); });
}

QString LogView::pathFor(const QString &id)
{
    if (id.isEmpty())
        return {};
#ifdef Q_OS_MACOS
    return u"/Library/Logs/TunnelDeck/"_s + id + u".log"_s;
#else
    return u"/var/log/tunneldeck/"_s + id + u".log"_s;
#endif
}

void LogView::setProfile(const QString &id)
{
    if (id == m_id)
        return;
    m_id = id;
    m_size = -1;
    m_modified = {};
    m_text->clear();
    if (isVisible())
        reload(true);
}

void LogView::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    reload(true);
    m_timer.start();
}

void LogView::hideEvent(QHideEvent *event)
{
    QWidget::hideEvent(event);
    m_timer.stop();
}

void LogView::changeEvent(QEvent *event)
{
    QWidget::changeEvent(event);
    if (event->type() == QEvent::PaletteChange)
        m_colors->rehighlight();
}

void LogView::reload(bool force)
{
    const QString path = pathFor(m_id);
    m_where->setTextIfChanged(QDir::toNativeSeparators(path));
    const QFileInfo info(path);
    m_copy->setEnabled(info.exists());
    m_reveal->setEnabled(info.exists());
    if (!force && info.exists() && info.size() == m_size && info.lastModified() == m_modified)
        return;
    m_size = info.exists() ? info.size() : -1;
    m_modified = info.lastModified();

    QString text;
    QFile file(path);
    if (m_id.isEmpty()) {
        m_text->setPlaceholderText(tr("Connections made outside TunnelDeck have no log here."));
    } else if (!info.exists()) {
        m_text->setPlaceholderText(tr("Nothing logged yet for this connection."));
    } else if (!file.open(QIODevice::ReadOnly)) {
        m_text->setPlaceholderText(tr("The log could not be read: %1").arg(file.errorString()));
    } else {
        const qint64 size = file.size();
        QByteArray bytes;
        if (size > Tail) {
            file.seek(size - Tail);
            bytes = file.read(Tail);
            // from the first whole line
            bytes.remove(0, bytes.indexOf('\n') + 1);
        } else {
            bytes = file.readAll();
        }
        text = QString::fromUtf8(bytes);
    }
    if (text == m_text->toPlainText())
        return;
    QScrollBar *bar = m_text->verticalScrollBar();
    const bool atEnd = bar->value() >= bar->maximum() - 4;
    const int was = bar->value();
    m_text->setPlainText(text);
    bar->setValue(atEnd ? bar->maximum() : was);
}

void LogView::reveal()
{
    const QString path = pathFor(m_id);
#ifdef Q_OS_MACOS
    QProcess::startDetached(u"/usr/bin/open"_s, {u"-R"_s, path});
#else
    QDesktopServices::openUrl(QUrl::fromLocalFile(QFileInfo(path).absolutePath()));
#endif
}
